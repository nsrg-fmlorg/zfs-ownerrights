// SPDX-License-Identifier: CDDL-1.0
/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * https://opensource.org/license/CDDL-1.0.
 */
/*
 * Copyright (c) 2011, Lawrence Livermore National Security, LLC.
 *
 * Extended attributes (xattr) on Solaris are implemented as files
 * which exist in a hidden xattr directory.  These extended attributes
 * can be accessed using the attropen() system call which opens
 * the extended attribute.  It can then be manipulated just like
 * a standard file descriptor.  This has a couple advantages such
 * as practically no size limit on the file, and the extended
 * attributes permissions may differ from those of the parent file.
 * This interface is really quite clever, but it's also completely
 * different than what is supported on Linux.  It also comes with a
 * steep performance penalty when accessing small xattrs because they
 * are not stored with the parent file.
 *
 * Under Linux extended attributes are manipulated by the system
 * calls getxattr(2), setxattr(2), and listxattr(2).  They consider
 * extended attributes to be name/value pairs where the name is a
 * NULL terminated string.  The name must also include one of the
 * following namespace prefixes:
 *
 *   user     - No restrictions and is available to user applications.
 *   trusted  - Restricted to kernel and root (CAP_SYS_ADMIN) use.
 *   system   - Used for access control lists (system.nfs4_acl, etc).
 *   security - Used by SELinux to store a files security context.
 *
 * The value under Linux to limited to 65536 bytes of binary data.
 * In practice, individual xattrs tend to be much smaller than this
 * and are typically less than 100 bytes.  A good example of this
 * are the security.selinux xattrs which are less than 100 bytes and
 * exist for every file when xattr labeling is enabled.
 *
 * The Linux xattr implementation has been written to take advantage of
 * this typical usage.  When the dataset property 'xattr=sa' is set,
 * then xattrs will be preferentially stored as System Attributes (SA).
 * This allows tiny xattrs (~100 bytes) to be stored with the dnode and
 * up to 64k of xattrs to be stored in the spill block.  If additional
 * xattr space is required, which is unlikely under Linux, they will
 * be stored using the traditional directory approach.
 *
 * This optimization results in roughly a 3x performance improvement
 * when accessing xattrs because it avoids the need to perform a seek
 * for every xattr value.  When multiple xattrs are stored per-file
 * the performance improvements are even greater because all of the
 * xattrs stored in the spill block will be cached.
 *
 * However, by default SA based xattrs are disabled in the Linux port
 * to maximize compatibility with other implementations.  If you do
 * enable SA based xattrs then they will not be visible on platforms
 * which do not support this feature.
 *
 * NOTE: One additional consequence of the xattr directory implementation
 * is that when an extended attribute is manipulated an inode is created.
 * This inode will exist in the Linux inode cache but there will be no
 * associated entry in the dentry cache which references it.  This is
 * safe but it may result in some confusion.  Enabling SA based xattrs
 * largely avoids the issue except in the overflow case.
 */

#include <sys/cmn_err.h>
#include <sys/dmu_objset.h>
#include <sys/zfs_znode.h>
#include <sys/zfs_vfsops.h>
#include <sys/zfs_vnops.h>
#include <sys/zfs_acl.h>
#include <sys/zfs_acl_impl.h>
#include <sys/spa.h>
#include <sys/zfeature.h>
#include <sys/zap.h>
#include <sys/vfs.h>
#include <sys/zpl.h>
#include <linux/vfs_compat.h>

#ifdef HAVE_IOPS_NFS4_ACL
#include <linux/nfs4_acl.h>
#endif

#define	NFS4ACL_XATTR		"system.nfs4_acl"
/* Provisional; see nfs4acl_port_hides(). */
#define	NFS4XDACL_XATTR		"system.nfs4_xdacl"

enum xattr_permission {
	XAPERM_DENY,
	XAPERM_ALLOW,
	XAPERM_COMPAT,
};

typedef struct xattr_filldir {
	size_t size;
	size_t offset;
	char *buf;
	struct dentry *dentry;
} xattr_filldir_t;

static enum xattr_permission zpl_xattr_permission(xattr_filldir_t *,
    const char *, int);

static int zfs_xattr_compat = 0;

/*
 * Determine is a given xattr name should be visible and if so copy it
 * in to the provided buffer (xf->buf).
 */
static int
zpl_xattr_filldir(xattr_filldir_t *xf, const char *name, int name_len)
{
	enum xattr_permission perm;

	/* Check permissions using the per-namespace list xattr handler. */
	perm = zpl_xattr_permission(xf, name, name_len);
	if (perm == XAPERM_DENY)
		return (0);

	/* Prefix the name with "user." if it does not have a namespace. */
	if (perm == XAPERM_COMPAT) {
		if (xf->buf) {
			if (xf->offset + XATTR_USER_PREFIX_LEN + 1 > xf->size)
				return (-ERANGE);

			memcpy(xf->buf + xf->offset, XATTR_USER_PREFIX,
			    XATTR_USER_PREFIX_LEN);
			xf->buf[xf->offset + XATTR_USER_PREFIX_LEN] = '\0';
		}

		xf->offset += XATTR_USER_PREFIX_LEN;
	}

	/* When xf->buf is NULL only calculate the required size. */
	if (xf->buf) {
		if (xf->offset + name_len + 1 > xf->size)
			return (-ERANGE);

		memcpy(xf->buf + xf->offset, name, name_len);
		xf->buf[xf->offset + name_len] = '\0';
	}

	xf->offset += (name_len + 1);

	return (0);
}

/*
 * Read as many directory entry names as will fit in to the provided buffer,
 * or when no buffer is provided calculate the required buffer size.
 */
static int
zpl_xattr_readdir(struct inode *dxip, xattr_filldir_t *xf)
{
	zap_cursor_t zc;
	zap_attribute_t	*zap = zap_attribute_alloc();
	int error;

	zap_cursor_init(&zc, ITOZSB(dxip)->z_os, ITOZ(dxip)->z_id);

	while ((error = -zap_cursor_retrieve(&zc, zap)) == 0) {

		if (zap->za_integer_length != 8 || zap->za_num_integers != 1) {
			error = -ENXIO;
			break;
		}

		error = zpl_xattr_filldir(xf, zap->za_name,
		    strlen(zap->za_name));
		if (error)
			break;

		zap_cursor_advance(&zc);
	}

	zap_cursor_fini(&zc);
	zap_attribute_free(zap);

	if (error == -ENOENT)
		error = 0;

	return (error);
}

static ssize_t
zpl_xattr_list_dir(xattr_filldir_t *xf, cred_t *cr)
{
	struct inode *ip = xf->dentry->d_inode;
	struct inode *dxip = NULL;
	znode_t *dxzp;
	int error;

	/* Lookup the xattr directory */
	error = -zfs_lookup(ITOZ(ip), NULL, &dxzp, LOOKUP_XATTR,
	    cr, NULL, NULL);
	if (error) {
		if (error == -ENOENT)
			error = 0;

		return (error);
	}

	dxip = ZTOI(dxzp);
	error = zpl_xattr_readdir(dxip, xf);
	iput(dxip);

	return (error);
}

static ssize_t
zpl_xattr_list_sa(xattr_filldir_t *xf)
{
	znode_t *zp = ITOZ(xf->dentry->d_inode);
	nvpair_t *nvp = NULL;
	int error = 0;

	mutex_enter(&zp->z_lock);
	if (zp->z_xattr_cached == NULL)
		error = -zfs_sa_get_xattr(zp);
	mutex_exit(&zp->z_lock);

	if (error)
		return (error);

	ASSERT(zp->z_xattr_cached);

	while ((nvp = nvlist_next_nvpair(zp->z_xattr_cached, nvp)) != NULL) {
		ASSERT3U(nvpair_type(nvp), ==, DATA_TYPE_BYTE_ARRAY);

		error = zpl_xattr_filldir(xf, nvpair_name(nvp),
		    strlen(nvpair_name(nvp)));
		if (error)
			return (error);
	}

	return (0);
}

ssize_t
zpl_xattr_list(struct dentry *dentry, char *buffer, size_t buffer_size)
{
	znode_t *zp = ITOZ(dentry->d_inode);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	xattr_filldir_t xf = { buffer_size, 0, buffer, dentry };
	cred_t *cr = CRED();
	fstrans_cookie_t cookie;
	int error = 0;

	crhold(cr);
	cookie = spl_fstrans_mark();
	if ((error = zpl_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		goto out1;
	rw_enter(&zp->z_xattr_lock, RW_READER);

	if (zfsvfs->z_acl_type == ZFS_ACLTYPE_NFSV4 &&
	    !(zp->z_pflags & ZFS_ACL_TRIVIAL)) {
		error = zpl_xattr_filldir(&xf, NFS4ACL_XATTR,
		    sizeof (NFS4ACL_XATTR) - 1);
		if (error)
			goto out;
		error = zpl_xattr_filldir(&xf, NFS4XDACL_XATTR,
		    sizeof (NFS4XDACL_XATTR) - 1);
		if (error)
			goto out;
	}

	if (zfsvfs->z_use_sa && zp->z_is_sa) {
		error = zpl_xattr_list_sa(&xf);
		if (error)
			goto out;
	}

	error = zpl_xattr_list_dir(&xf, cr);
	if (error)
		goto out;

	error = xf.offset;
out:

	rw_exit(&zp->z_xattr_lock);
	zpl_exit(zfsvfs, FTAG);
out1:
	spl_fstrans_unmark(cookie);
	crfree(cr);

	return (error);
}

static int
zpl_xattr_get_dir(struct inode *ip, const char *name, void *value,
    size_t size, cred_t *cr)
{
	fstrans_cookie_t cookie;
	struct inode *xip = NULL;
	znode_t *dxzp = NULL;
	znode_t *xzp = NULL;
	int error;

	/* Lookup the xattr directory */
	error = -zfs_lookup(ITOZ(ip), NULL, &dxzp, LOOKUP_XATTR,
	    cr, NULL, NULL);
	if (error)
		goto out;

	/* Lookup a specific xattr name in the directory */
	error = -zfs_lookup(dxzp, (char *)name, &xzp, 0, cr, NULL, NULL);
	if (error)
		goto out;

	xip = ZTOI(xzp);
	if (!size) {
		error = i_size_read(xip);
		goto out;
	}

	if (size < i_size_read(xip)) {
		error = -ERANGE;
		goto out;
	}

	struct iovec iov;
	iov.iov_base = (void *)value;
	iov.iov_len = size;

	zfs_uio_t uio;
	zfs_uio_iovec_init(&uio, &iov, 1, 0, UIO_SYSSPACE, size, 0);

	cookie = spl_fstrans_mark();
	error = -zfs_read(ITOZ(xip), &uio, 0, cr);
	spl_fstrans_unmark(cookie);

	if (error == 0)
		error = size - zfs_uio_resid(&uio);
out:
	if (xzp)
		zrele(xzp);

	if (dxzp)
		zrele(dxzp);

	return (error);
}

static int
zpl_xattr_get_sa(struct inode *ip, const char *name, void *value, size_t size)
{
	znode_t *zp = ITOZ(ip);
	uchar_t *nv_value;
	uint_t nv_size;
	int error = 0;

	ASSERT(RW_LOCK_HELD(&zp->z_xattr_lock));

	mutex_enter(&zp->z_lock);
	if (zp->z_xattr_cached == NULL)
		error = -zfs_sa_get_xattr(zp);
	mutex_exit(&zp->z_lock);

	if (error)
		return (error);

	ASSERT(zp->z_xattr_cached);
	error = -nvlist_lookup_byte_array(zp->z_xattr_cached, name,
	    &nv_value, &nv_size);
	if (error)
		return (error);

	if (size == 0 || value == NULL)
		return (nv_size);

	if (size < nv_size)
		return (-ERANGE);

	memcpy(value, nv_value, nv_size);

	return (nv_size);
}

static int
__zpl_xattr_get(struct inode *ip, const char *name, void *value, size_t size,
    cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int error;

	ASSERT(RW_LOCK_HELD(&zp->z_xattr_lock));

	if (zfsvfs->z_use_sa && zp->z_is_sa) {
		error = zpl_xattr_get_sa(ip, name, value, size);
		if (error != -ENOENT)
			goto out;
	}

	/* Known to have no xattr directory; skip the directory lookup. */
	if (zp->z_xattr_dir_absent) {
		error = -ENOENT;
		goto out;
	}

	error = zpl_xattr_get_dir(ip, name, value, size, cr);
out:
	if (error == -ENOENT)
		error = -ENODATA;

	return (error);
}

#define	XATTR_NOENT	0x0
#define	XATTR_IN_SA	0x1
#define	XATTR_IN_DIR	0x2
/* check where the xattr resides */
static int
__zpl_xattr_where(struct inode *ip, const char *name, int *where, cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int error;

	ASSERT(where);
	ASSERT(RW_LOCK_HELD(&zp->z_xattr_lock));

	*where = XATTR_NOENT;
	if (zfsvfs->z_use_sa && zp->z_is_sa) {
		error = zpl_xattr_get_sa(ip, name, NULL, 0);
		if (error >= 0)
			*where |= XATTR_IN_SA;
		else if (error != -ENOENT)
			return (error);
	}

	error = zpl_xattr_get_dir(ip, name, NULL, 0, cr);
	if (error >= 0)
		*where |= XATTR_IN_DIR;
	else if (error != -ENOENT)
		return (error);

	if (*where == (XATTR_IN_SA|XATTR_IN_DIR))
		cmn_err(CE_WARN, "ZFS: inode %p has xattr \"%s\""
		    " in both SA and dir", ip, name);
	if (*where == XATTR_NOENT)
		error = -ENODATA;
	else
		error = 0;
	return (error);
}

static int
zpl_xattr_get(struct inode *ip, const char *name, void *value, size_t size)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	cred_t *cr = CRED();
	fstrans_cookie_t cookie;
	int error;

	crhold(cr);
	cookie = spl_fstrans_mark();
	if ((error = zpl_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		goto out;
	rw_enter(&zp->z_xattr_lock, RW_READER);
	error = __zpl_xattr_get(ip, name, value, size, cr);
	rw_exit(&zp->z_xattr_lock);
	zpl_exit(zfsvfs, FTAG);
out:
	spl_fstrans_unmark(cookie);
	crfree(cr);

	return (error);
}

static int
zpl_xattr_set_dir(struct inode *ip, const char *name, const void *value,
    size_t size, int flags, cred_t *cr)
{
	znode_t *dxzp = NULL;
	znode_t *xzp = NULL;
	vattr_t *vap = NULL;
	int lookup_flags, error;
	const int xattr_mode = S_IFREG | 0644;
	loff_t pos = 0;

	/*
	 * Lookup the xattr directory.  When we're adding an entry pass
	 * CREATE_XATTR_DIR to ensure the xattr directory is created.
	 * When removing an entry this flag is not passed to avoid
	 * unnecessarily creating a new xattr directory.
	 */
	lookup_flags = LOOKUP_XATTR;
	if (value != NULL)
		lookup_flags |= CREATE_XATTR_DIR;

	error = -zfs_lookup(ITOZ(ip), NULL, &dxzp, lookup_flags,
	    cr, NULL, NULL);
	if (error)
		goto out;

	/* Lookup a specific xattr name in the directory */
	error = -zfs_lookup(dxzp, (char *)name, &xzp, 0, cr, NULL, NULL);
	if (error && (error != -ENOENT))
		goto out;

	error = 0;

	/* Remove a specific name xattr when value is set to NULL. */
	if (value == NULL) {
		if (xzp)
			error = -zfs_remove(dxzp, (char *)name, cr, 0);

		goto out;
	}

	/* Lookup failed create a new xattr. */
	if (xzp == NULL) {
		vap = kmem_zalloc(sizeof (vattr_t), KM_SLEEP);
		vap->va_mode = xattr_mode;
		vap->va_mask = ATTR_MODE;
		vap->va_uid = crgetuid(cr);
		vap->va_gid = crgetgid(cr);

		error = -zfs_create(dxzp, (char *)name, vap, 0, 0644, &xzp,
		    cr, ATTR_NOACLCHECK, NULL);
		if (error)
			goto out;
	}

	ASSERT(xzp != NULL);

	error = -zfs_freesp(xzp, 0, 0, xattr_mode, TRUE);
	if (error)
		goto out;

	error = -zfs_write_simple(xzp, value, size, pos, NULL);
out:
	if (error == 0) {
		zpl_inode_set_ctime_to_ts(ip, current_time(ip));
		atomic_inc_64(&ITOZ(ip)->z_seq);
		zfs_mark_inode_dirty(ip);
	}

	if (vap)
		kmem_free(vap, sizeof (vattr_t));

	if (xzp)
		zrele(xzp);

	if (dxzp)
		zrele(dxzp);

	if (error == -ENOENT)
		error = -ENODATA;

	ASSERT3S(error, <=, 0);

	return (error);
}

static int
zpl_xattr_set_sa(struct inode *ip, const char *name, const void *value,
    size_t size, int flags, cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	nvlist_t *nvl;
	size_t sa_size;
	int error = 0;

	mutex_enter(&zp->z_lock);
	if (zp->z_xattr_cached == NULL)
		error = -zfs_sa_get_xattr(zp);
	mutex_exit(&zp->z_lock);

	if (error)
		return (error);

	ASSERT(zp->z_xattr_cached);
	nvl = zp->z_xattr_cached;

	if (value == NULL) {
		error = -nvlist_remove(nvl, name, DATA_TYPE_BYTE_ARRAY);
		if (error == -ENOENT)
			error = zpl_xattr_set_dir(ip, name, NULL, 0, flags, cr);
	} else {
		/* Limited to 32k to keep nvpair memory allocations small */
		if (size > DXATTR_MAX_ENTRY_SIZE)
			return (-EFBIG);

		/* Prevent the DXATTR SA from consuming the entire SA region */
		error = -nvlist_size(nvl, &sa_size, NV_ENCODE_XDR);
		if (error)
			return (error);

		if (sa_size > DXATTR_MAX_SA_SIZE)
			return (-EFBIG);

		error = -nvlist_add_byte_array(nvl, name,
		    (uchar_t *)value, size);
	}

	/*
	 * Update the SA for additions, modifications, and removals. On
	 * error drop the inconsistent cached version of the nvlist, it
	 * will be reconstructed from the ARC when next accessed.
	 */
	if (error == 0)
		error = -zfs_sa_set_xattr(zp, name, value, size);

	if (error) {
		nvlist_free(nvl);
		zp->z_xattr_cached = NULL;
	}

	ASSERT3S(error, <=, 0);

	return (error);
}

static int
zpl_xattr_set(struct inode *ip, const char *name, const void *value,
    size_t size, int flags)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	cred_t *cr = CRED();
	fstrans_cookie_t cookie;
	int where;
	int error;

	crhold(cr);
	cookie = spl_fstrans_mark();
	if ((error = zpl_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		goto out1;
	rw_enter(&zp->z_xattr_lock, RW_WRITER);

	/*
	 * Before setting the xattr check to see if it already exists.
	 * This is done to ensure the following optional flags are honored.
	 *
	 *   XATTR_CREATE: fail if xattr already exists
	 *   XATTR_REPLACE: fail if xattr does not exist
	 *
	 * We also want to know if it resides in sa or dir, so we can make
	 * sure we don't end up with duplicate in both places.
	 */
	error = __zpl_xattr_where(ip, name, &where, cr);
	if (error < 0) {
		if (error != -ENODATA)
			goto out;
		if (flags & XATTR_REPLACE)
			goto out;

		/* The xattr to be removed already doesn't exist */
		error = 0;
		if (value == NULL)
			goto out;
	} else {
		error = -EEXIST;
		if (flags & XATTR_CREATE)
			goto out;
	}

	/* Preferentially store the xattr as a SA for better performance */
	if (zfsvfs->z_use_sa && zp->z_is_sa &&
	    (zfsvfs->z_xattr_sa || (value == NULL && where & XATTR_IN_SA))) {
		error = zpl_xattr_set_sa(ip, name, value, size, flags, cr);
		if (error == 0) {
			/*
			 * Successfully put into SA, we need to clear the one
			 * in dir.
			 */
			if (where & XATTR_IN_DIR)
				zpl_xattr_set_dir(ip, name, NULL, 0, 0, cr);
			goto out;
		}
	}

	error = zpl_xattr_set_dir(ip, name, value, size, flags, cr);
	/*
	 * Successfully put into dir, we need to clear the one in SA.
	 */
	if (error == 0 && (where & XATTR_IN_SA))
		zpl_xattr_set_sa(ip, name, NULL, 0, 0, cr);
out:
	rw_exit(&zp->z_xattr_lock);
	zpl_exit(zfsvfs, FTAG);
out1:
	spl_fstrans_unmark(cookie);
	crfree(cr);
	ASSERT3S(error, <=, 0);

	return (error);
}

/*
 * Extended user attributes
 *
 * "Extended user attributes may be assigned to files and directories for
 * storing arbitrary additional information such as the mime type,
 * character set or encoding of a file.  The access permissions for user
 * attributes are defined by the file permission bits: read permission
 * is required to retrieve the attribute value, and writer permission is
 * required to change it.
 *
 * The file permission bits of regular files and directories are
 * interpreted differently from the file permission bits of special
 * files and symbolic links.  For regular files and directories the file
 * permission bits define access to the file's contents, while for
 * device special files they define access to the device described by
 * the special file.  The file permissions of symbolic links are not
 * used in access checks.  These differences would allow users to
 * consume filesystem resources in a way not controllable by disk quotas
 * for group or world writable special files and directories.
 *
 * For this reason, extended user attributes are allowed only for
 * regular files and directories, and access to extended user attributes
 * is restricted to the owner and to users with appropriate capabilities
 * for directories with the sticky bit set (see the chmod(1) manual page
 * for an explanation of the sticky bit)." - xattr(7)
 *
 * ZFS allows extended user attributes to be disabled administratively
 * by setting the 'xattr=off' property on the dataset.
 */

/*
 * Concatenate prefix + name into a NUL-terminated stack buffer.
 * Linux fs/xattr.c (import_xattr_name) caps the full xattr name at
 * XATTR_NAME_MAX before any handler runs, so XATTR_NAME_MAX + 1
 * bytes always fit.
 */
static inline void
zpl_xattr_join_name(char *buf, size_t buflen, const char *prefix,
    size_t prefix_len, const char *name, size_t name_len)
{
	ASSERT3U(prefix_len + name_len + 1, <=, buflen);

	memcpy(buf, prefix, prefix_len);
	memcpy(buf + prefix_len, name, name_len);
	buf[prefix_len + name_len] = '\0';
}

/*
 * draft-ietf-nfsv4-acls-update-06 8.3.7 and 8.3.8 (L5381-5384, L5531-5545):
 * reading user extended attributes is ACE4_READ_EXT_ATTRS and writing them
 * ACE4_WRITE_EXT_ATTRS, for GETXATTR and SETXATTR of NFSv4.2 too.  The VFS
 * has already asked zpl_permission() for read or write, so on Linux these
 * are needed as well as ACE_READ_DATA and ACE_WRITE_DATA, not instead.
 * Listing the names is left to the read of the directory of attributes.
 */
static int
zpl_xattr_user_access(struct inode *ip, uint32_t need)
{
	zfsvfs_t *zfsvfs = ITOZSB(ip);
	fstrans_cookie_t cookie;
	cred_t *cr = CRED();
	int error;

	if (zfsvfs->z_acl_type != ZFS_ACLTYPE_NFSV4 || zfs_acl_ext_attrs_old)
		return (0);
	crhold(cr);
	cookie = spl_fstrans_mark();
	if ((error = zpl_enter_verify_zp(zfsvfs, ITOZ(ip), FTAG)) == 0) {
		error = -zfs_zaccess(ITOZ(ip), need, 0, B_FALSE, cr);
		zpl_exit(zfsvfs, FTAG);
	}
	spl_fstrans_unmark(cookie);
	crfree(cr);
	return (error);
}

static int
__zpl_xattr_user_list(struct inode *ip, char *list, size_t list_size,
    const char *name, size_t name_len)
{
	return (ITOZSB(ip)->z_flags & ZSB_XATTR);
}
ZPL_XATTR_LIST_WRAPPER(zpl_xattr_user_list);

static int
__zpl_xattr_user_get(struct inode *ip, const char *name,
    void *value, size_t size)
{
	int error;
	/* xattr_resolve_name will do this for us if this is defined */
	if (ZFS_XA_NS_PREFIX_FORBIDDEN(name))
		return (-EINVAL);
	if (!(ITOZSB(ip)->z_flags & ZSB_XATTR))
		return (-EOPNOTSUPP);
	if ((error = zpl_xattr_user_access(ip, ACE_READ_EXT_ATTRS)) != 0)
		return (error);

	/*
	 * Try to look up the name with the namespace prefix first for
	 * compatibility with xattrs from this platform.  If that fails,
	 * try again without the namespace prefix for compatibility with
	 * other platforms.
	 */
	char xattr_name[XATTR_NAME_MAX + 1];

	zpl_xattr_join_name(xattr_name, sizeof (xattr_name),
	    XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN,
	    name, strlen(name));

	error = zpl_xattr_get(ip, xattr_name, value, size);
	if (error == -ENODATA)
		error = zpl_xattr_get(ip, name, value, size);

	return (error);
}
ZPL_XATTR_GET_WRAPPER(zpl_xattr_user_get);

static int
__zpl_xattr_user_set(zidmap_t *idmap,
    struct inode *ip, const char *name,
    const void *value, size_t size, int flags)
{
	(void) idmap;
	int error = 0;
	/* xattr_resolve_name will do this for us if this is defined */
	if (ZFS_XA_NS_PREFIX_FORBIDDEN(name))
		return (-EINVAL);
	if (!(ITOZSB(ip)->z_flags & ZSB_XATTR))
		return (-EOPNOTSUPP);
	if ((error = zpl_xattr_user_access(ip, ACE_WRITE_EXT_ATTRS)) != 0)
		return (error);

	/*
	 * Remove alternate compat version of the xattr so we only set the
	 * version specified by the zfs_xattr_compat tunable.
	 *
	 * The following flags must be handled correctly:
	 *
	 *   XATTR_CREATE: fail if xattr already exists
	 *   XATTR_REPLACE: fail if xattr does not exist
	 */
	char prefixed_name[XATTR_NAME_MAX + 1];
	const char *clear_name, *set_name;

	zpl_xattr_join_name(prefixed_name, sizeof (prefixed_name),
	    XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN,
	    name, strlen(name));

	if (zfs_xattr_compat) {
		clear_name = prefixed_name;
		set_name = name;
	} else {
		clear_name = name;
		set_name = prefixed_name;
	}
	/*
	 * Clear the old value with the alternative name format, if it exists.
	 */
	error = zpl_xattr_set(ip, clear_name, NULL, 0, flags);
	/*
	 * XATTR_CREATE was specified and we failed to clear the xattr
	 * because it already exists.  Stop here.
	 */
	if (error == -EEXIST)
		return (error);
	/*
	 * If XATTR_REPLACE was specified and we succeeded to clear
	 * an xattr, we don't need to replace anything when setting
	 * the new value.  If we failed with -ENODATA that's fine,
	 * there was nothing to be cleared and we can ignore the error.
	 */
	if (error == 0)
		flags &= ~XATTR_REPLACE;
	/*
	 * Set the new value with the configured name format.
	 */
	return (zpl_xattr_set(ip, set_name, value, size, flags));
}
ZPL_XATTR_SET_WRAPPER(zpl_xattr_user_set);

static xattr_handler_t zpl_xattr_user_handler =
{
	.prefix	= XATTR_USER_PREFIX,
	.list	= zpl_xattr_user_list,
	.get	= zpl_xattr_user_get,
	.set	= zpl_xattr_user_set,
};

/*
 * Trusted extended attributes
 *
 * "Trusted extended attributes are visible and accessible only to
 * processes that have the CAP_SYS_ADMIN capability.  Attributes in this
 * class are used to implement mechanisms in user space (i.e., outside
 * the kernel) which keep information in extended attributes to which
 * ordinary processes should not have access." - xattr(7)
 */
static int
__zpl_xattr_trusted_list(struct inode *ip, char *list, size_t list_size,
    const char *name, size_t name_len)
{
	return (capable(CAP_SYS_ADMIN));
}
ZPL_XATTR_LIST_WRAPPER(zpl_xattr_trusted_list);

static int
__zpl_xattr_trusted_get(struct inode *ip, const char *name,
    void *value, size_t size)
{
	char xattr_name[XATTR_NAME_MAX + 1];

	if (!capable(CAP_SYS_ADMIN))
		return (-EACCES);

	zpl_xattr_join_name(xattr_name, sizeof (xattr_name),
	    XATTR_TRUSTED_PREFIX, XATTR_TRUSTED_PREFIX_LEN,
	    name, strlen(name));

	return (zpl_xattr_get(ip, xattr_name, value, size));
}
ZPL_XATTR_GET_WRAPPER(zpl_xattr_trusted_get);

static int
__zpl_xattr_trusted_set(zidmap_t *idmap,
    struct inode *ip, const char *name,
    const void *value, size_t size, int flags)
{
	(void) idmap;
	char xattr_name[XATTR_NAME_MAX + 1];

	if (!capable(CAP_SYS_ADMIN))
		return (-EACCES);

	zpl_xattr_join_name(xattr_name, sizeof (xattr_name),
	    XATTR_TRUSTED_PREFIX, XATTR_TRUSTED_PREFIX_LEN,
	    name, strlen(name));

	return (zpl_xattr_set(ip, xattr_name, value, size, flags));
}
ZPL_XATTR_SET_WRAPPER(zpl_xattr_trusted_set);

static xattr_handler_t zpl_xattr_trusted_handler = {
	.prefix	= XATTR_TRUSTED_PREFIX,
	.list	= zpl_xattr_trusted_list,
	.get	= zpl_xattr_trusted_get,
	.set	= zpl_xattr_trusted_set,
};

/*
 * Extended security attributes
 *
 * "The security attribute namespace is used by kernel security modules,
 * such as Security Enhanced Linux, and also to implement file
 * capabilities (see capabilities(7)).  Read and write access
 * permissions to security attributes depend on the policy implemented
 * for each security attribute by the security module.  When no security
 * module is loaded, all processes have read access to extended security
 * attributes, and write access is limited to processes that have the
 * CAP_SYS_ADMIN capability." - xattr(7)
 */
static int
__zpl_xattr_security_list(struct inode *ip, char *list, size_t list_size,
    const char *name, size_t name_len)
{
	return (1);
}
ZPL_XATTR_LIST_WRAPPER(zpl_xattr_security_list);

static int
__zpl_xattr_security_get(struct inode *ip, const char *name,
    void *value, size_t size)
{
	char xattr_name[XATTR_NAME_MAX + 1];

	zpl_xattr_join_name(xattr_name, sizeof (xattr_name),
	    XATTR_SECURITY_PREFIX, XATTR_SECURITY_PREFIX_LEN,
	    name, strlen(name));

	return (zpl_xattr_get(ip, xattr_name, value, size));
}
ZPL_XATTR_GET_WRAPPER(zpl_xattr_security_get);

static int
__zpl_xattr_security_set(zidmap_t *idmap,
    struct inode *ip, const char *name,
    const void *value, size_t size, int flags)
{
	(void) idmap;
	char xattr_name[XATTR_NAME_MAX + 1];

	zpl_xattr_join_name(xattr_name, sizeof (xattr_name),
	    XATTR_SECURITY_PREFIX, XATTR_SECURITY_PREFIX_LEN,
	    name, strlen(name));

	return (zpl_xattr_set(ip, xattr_name, value, size, flags));
}
ZPL_XATTR_SET_WRAPPER(zpl_xattr_security_set);

static int
zpl_xattr_security_init_impl(struct inode *ip, const struct xattr *xattrs,
    void *fs_info)
{
	const struct xattr *xattr;
	int error = 0;

	for (xattr = xattrs; xattr->name != NULL; xattr++) {
		error = __zpl_xattr_security_set(NULL, ip,
		    xattr->name, xattr->value, xattr->value_len, 0);

		if (error < 0)
			break;
	}

	return (error);
}

int
zpl_xattr_security_init(struct inode *ip, struct inode *dip,
    const struct qstr *qstr)
{
	return security_inode_init_security(ip, dip, qstr,
	    &zpl_xattr_security_init_impl, NULL);
}

/*
 * Security xattr namespace handlers.
 */
static xattr_handler_t zpl_xattr_security_handler = {
	.prefix	= XATTR_SECURITY_PREFIX,
	.list	= zpl_xattr_security_list,
	.get	= zpl_xattr_security_get,
	.set	= zpl_xattr_security_set,
};

/*
 * Extended system attributes
 *
 * "Extended system attributes are used by the kernel to store system
 * objects such as Access Control Lists.  Read and write access permissions
 * to system attributes depend on the policy implemented for each system
 * attribute implemented by filesystems in the kernel." - xattr(7)
 */
#ifdef CONFIG_FS_POSIX_ACL
int
zpl_set_posix_acl(struct inode *ip, struct posix_acl *acl, int type)
{
	char *name, *value = NULL;
	int error = 0;
	size_t size = 0;

	if (S_ISLNK(ip->i_mode))
		return (-EOPNOTSUPP);

	switch (type) {
	case ACL_TYPE_ACCESS:
		name = XATTR_NAME_POSIX_ACL_ACCESS;
		if (acl) {
			umode_t mode = ip->i_mode;
			error = posix_acl_equiv_mode(acl, &mode);
			if (error < 0) {
				return (error);
			} else {
				/*
				 * The mode bits will have been set by
				 * ->zfs_setattr()->zfs_acl_chmod_setattr()
				 * using the ZFS ACL conversion.  If they
				 * differ from the Posix ACL conversion dirty
				 * the inode to write the Posix mode bits.
				 */
				if (ip->i_mode != mode) {
					ip->i_mode = ITOZ(ip)->z_mode = mode;
					zpl_inode_set_ctime_to_ts(ip,
					    current_time(ip));
					atomic_inc_64(&ITOZ(ip)->z_seq);
					zfs_mark_inode_dirty(ip);
				}

				if (error == 0)
					acl = NULL;
			}
		}
		break;

	case ACL_TYPE_DEFAULT:
		name = XATTR_NAME_POSIX_ACL_DEFAULT;
		if (!S_ISDIR(ip->i_mode))
			return (acl ? -EACCES : 0);
		break;

	default:
		return (-EINVAL);
	}

	if (acl) {
		size = posix_acl_xattr_size(acl->a_count);
		value = kmem_alloc(size, KM_SLEEP);

		error = zpl_acl_to_xattr(acl, value, size);
		if (error < 0) {
			kmem_free(value, size);
			return (error);
		}
	}

	error = zpl_xattr_set(ip, name, value, size, 0);
	if (value)
		kmem_free(value, size);

	if (!error) {
		if (acl)
			set_cached_acl(ip, type, acl);
		else
			forget_cached_acl(ip, type);
	}

	return (error);
}

struct posix_acl *
zpl_get_posix_acl(struct inode *ip, int type)
{
	struct posix_acl *acl;
	void *value = NULL;
	char *name;

	switch (type) {
	case ACL_TYPE_ACCESS:
		name = XATTR_NAME_POSIX_ACL_ACCESS;
		break;
	case ACL_TYPE_DEFAULT:
		name = XATTR_NAME_POSIX_ACL_DEFAULT;
		break;
	default:
		return (ERR_PTR(-EINVAL));
	}

	int size = zpl_xattr_get(ip, name, NULL, 0);
	if (size > 0) {
		value = kmem_alloc(size, KM_SLEEP);
		size = zpl_xattr_get(ip, name, value, size);
	}

	if (size > 0) {
		acl = zpl_acl_from_xattr(value, size);
	} else if (size == -ENODATA || size == -ENOSYS) {
		acl = NULL;
	} else {
		acl = ERR_PTR(-EIO);
	}

	if (size > 0)
		kmem_free(value, size);

	return (acl);
}

int
zpl_init_acl(struct inode *ip, struct inode *dir)
{
	struct posix_acl *acl = NULL;
	int error = 0;

	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (0);

	if (!S_ISLNK(ip->i_mode)) {
		acl = zpl_get_posix_acl(dir, ACL_TYPE_DEFAULT);
		if (IS_ERR(acl))
			return (PTR_ERR(acl));
		if (!acl) {
			ITOZ(ip)->z_mode = (ip->i_mode &= ~current_umask());
			zpl_inode_set_ctime_to_ts(ip, current_time(ip));
			atomic_inc_64(&ITOZ(ip)->z_seq);
			zfs_mark_inode_dirty(ip);
			return (0);
		}
	}

	if (acl) {
		umode_t mode;

		if (S_ISDIR(ip->i_mode)) {
			error = zpl_set_posix_acl(ip, acl, ACL_TYPE_DEFAULT);
			if (error)
				goto out;
		}

		mode = ip->i_mode;
		error = __posix_acl_create(&acl, GFP_KERNEL, &mode);
		if (error >= 0) {
			ip->i_mode = ITOZ(ip)->z_mode = mode;
			atomic_inc_64(&ITOZ(ip)->z_seq);
			zfs_mark_inode_dirty(ip);
			if (error > 0) {
				error = zpl_set_posix_acl(ip, acl,
				    ACL_TYPE_ACCESS);
			}
		}
	}
out:
	zpl_posix_acl_release(acl);

	return (error);
}

int
zpl_chmod_acl(struct inode *ip)
{
	struct posix_acl *acl;
	int error;

	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (0);

	if (S_ISLNK(ip->i_mode))
		return (-EOPNOTSUPP);

	acl = zpl_get_posix_acl(ip, ACL_TYPE_ACCESS);
	if (IS_ERR(acl) || !acl)
		return (PTR_ERR(acl));

	error = __posix_acl_chmod(&acl, GFP_KERNEL, ip->i_mode);
	if (!error)
		error = zpl_set_posix_acl(ip, acl, ACL_TYPE_ACCESS);

	zpl_posix_acl_release(acl);

	return (error);
}

static int
__zpl_xattr_acl_list_access(struct inode *ip, char *list, size_t list_size,
    const char *name, size_t name_len)
{
	char *xattr_name = XATTR_NAME_POSIX_ACL_ACCESS;
	size_t xattr_size = sizeof (XATTR_NAME_POSIX_ACL_ACCESS);

	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (0);

	if (list && xattr_size <= list_size)
		memcpy(list, xattr_name, xattr_size);

	return (xattr_size);
}
ZPL_XATTR_LIST_WRAPPER(zpl_xattr_acl_list_access);

static int
__zpl_xattr_acl_list_default(struct inode *ip, char *list, size_t list_size,
    const char *name, size_t name_len)
{
	char *xattr_name = XATTR_NAME_POSIX_ACL_DEFAULT;
	size_t xattr_size = sizeof (XATTR_NAME_POSIX_ACL_DEFAULT);

	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (0);

	if (list && xattr_size <= list_size)
		memcpy(list, xattr_name, xattr_size);

	return (xattr_size);
}
ZPL_XATTR_LIST_WRAPPER(zpl_xattr_acl_list_default);

static int
__zpl_xattr_acl_get_access(struct inode *ip, const char *name,
    void *buffer, size_t size)
{
	struct posix_acl *acl;
	int type = ACL_TYPE_ACCESS;
	int error;
	/* xattr_resolve_name will do this for us if this is defined */
	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (-EOPNOTSUPP);

	acl = zpl_get_posix_acl(ip, type);
	if (IS_ERR(acl))
		return (PTR_ERR(acl));
	if (acl == NULL)
		return (-ENODATA);

	error = zpl_acl_to_xattr(acl, buffer, size);
	zpl_posix_acl_release(acl);

	return (error);
}
ZPL_XATTR_GET_WRAPPER(zpl_xattr_acl_get_access);

static int
__zpl_xattr_acl_get_default(struct inode *ip, const char *name,
    void *buffer, size_t size)
{
	struct posix_acl *acl;
	int type = ACL_TYPE_DEFAULT;
	int error;
	/* xattr_resolve_name will do this for us if this is defined */
	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (-EOPNOTSUPP);

	acl = zpl_get_posix_acl(ip, type);
	if (IS_ERR(acl))
		return (PTR_ERR(acl));
	if (acl == NULL)
		return (-ENODATA);

	error = zpl_acl_to_xattr(acl, buffer, size);
	zpl_posix_acl_release(acl);

	return (error);
}
ZPL_XATTR_GET_WRAPPER(zpl_xattr_acl_get_default);

static int
__zpl_xattr_acl_set_access(zidmap_t *idmap,
    struct inode *ip, const char *name,
    const void *value, size_t size, int flags)
{
	struct posix_acl *acl;
	int type = ACL_TYPE_ACCESS;
	int error = 0;
	/* xattr_resolve_name will do this for us if this is defined */
	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (-EOPNOTSUPP);

	if (!zpl_inode_owner_or_capable(idmap, ip))
		return (-EPERM);

	if (value) {
		acl = zpl_acl_from_xattr(value, size);
		if (IS_ERR(acl))
			return (PTR_ERR(acl));
		else if (acl) {
			error = posix_acl_valid(ip->i_sb->s_user_ns, acl);
			if (error) {
				zpl_posix_acl_release(acl);
				return (error);
			}
		}
	} else {
		acl = NULL;
	}
	error = zpl_set_posix_acl(ip, acl, type);
	zpl_posix_acl_release(acl);

	return (error);
}
ZPL_XATTR_SET_WRAPPER(zpl_xattr_acl_set_access);

static int
__zpl_xattr_acl_set_default(zidmap_t *idmap,
    struct inode *ip, const char *name,
    const void *value, size_t size, int flags)
{
	struct posix_acl *acl;
	int type = ACL_TYPE_DEFAULT;
	int error = 0;
	/* xattr_resolve_name will do this for us if this is defined */
	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_POSIX)
		return (-EOPNOTSUPP);

	if (!zpl_inode_owner_or_capable(idmap, ip))
		return (-EPERM);

	if (value) {
		acl = zpl_acl_from_xattr(value, size);
		if (IS_ERR(acl))
			return (PTR_ERR(acl));
		else if (acl) {
			error = posix_acl_valid(ip->i_sb->s_user_ns, acl);
			if (error) {
				zpl_posix_acl_release(acl);
				return (error);
			}
		}
	} else {
		acl = NULL;
	}

	error = zpl_set_posix_acl(ip, acl, type);
	zpl_posix_acl_release(acl);

	return (error);
}
ZPL_XATTR_SET_WRAPPER(zpl_xattr_acl_set_default);

/*
 * ACL access xattr namespace handlers.
 *
 * Use .name instead of .prefix when available. xattr_resolve_name will match
 * whole name and reject anything that has .name only as prefix.
 */
static xattr_handler_t zpl_xattr_acl_access_handler = {
	.name	= XATTR_NAME_POSIX_ACL_ACCESS,
	.list	= zpl_xattr_acl_list_access,
	.get	= zpl_xattr_acl_get_access,
	.set	= zpl_xattr_acl_set_access,
	.flags	= ACL_TYPE_ACCESS,
};

/*
 * ACL default xattr namespace handlers.
 *
 * Use .name instead of .prefix. xattr_resolve_name will match whole name and
 * reject anything that has .name only as prefix.
 */
static xattr_handler_t zpl_xattr_acl_default_handler = {
	.name	= XATTR_NAME_POSIX_ACL_DEFAULT,
	.list	= zpl_xattr_acl_list_default,
	.get	= zpl_xattr_acl_get_default,
	.set	= zpl_xattr_acl_set_default,
	.flags	= ACL_TYPE_DEFAULT,
};

#endif /* CONFIG_FS_POSIX_ACL */

/*
 * system.nfs4_acl is the name and the format the NFS client gives the same
 * ACL (an XDR array of nfsace4, RFC 8881 section 6.2.1), so nfs4_getfacl(1)
 * and nfs4_setfacl(1) work on both.  The type, flag and mask values of ace_t
 * are those of nfsace4 (6.2.1.1, 6.2.1.3, 6.2.1.4), less the retention bits
 * ZFS has no place for.  There is no idmapper here: who is OWNER@, GROUP@,
 * EVERYONE@ or a number in the caller's user namespace; the other special
 * identifiers of 6.2.1.5 cannot be stored.  OWNER_RIGHTS@ is not one of
 * those: it is from draft-ietf-nfsv4-acls-update-06 8.4.3, and is stored as
 * an owner@ entry with ACE_OWNER_RIGHTS.  A mount's idmapping
 * does not reach the get handler, so ids read on an idmapped mount are those
 * of the file system, and setting is refused rather than storing the wrong
 * id.
 */
#define	NFS4ACL_FLAGS		0xff
#define	NFS4ACL_WHO_MAX		16
#define	NFS4ACL_OWNER_RIGHTS	"OWNER_RIGHTS@"
#define	NFS4ACL_CREATOR_OWNER	"CREATOR_OWNER@"
#define	NFS4ACL_CREATOR_GROUP	"CREATOR_GROUP@"

/*
 * An ACE ZFS cannot keep.  draft-ietf-nfsv4-acls-update-06 5.8 (L2205) and
 * 8.4 (L7546) want NFS4ERR_ATTRNOTSUPP for a type or a bit that is defined
 * but not supported, which nfsd makes of EOPNOTSUPP; a value nothing
 * defines is EINVAL.  The retention bits (8.3.1, L4722-4723) have no place
 * here.
 */
static int
nfs4acl_ace_check(uint32_t type, uint32_t flags, uint32_t mask)
{
	if (type > ACE_SYSTEM_ALARM_ACE_TYPE)
		return (-EOPNOTSUPP);
	if (mask & (ACE_WRITE_RETENTION|ACE_WRITE_RETENTION_HOLD))
		return (-EOPNOTSUPP);
	if ((flags & ~NFS4ACL_FLAGS) != 0 || (mask & ~ACE_ALL_PERMS) != 0)
		return (-EINVAL);
	return (0);
}

/*
 * A program that does not know OWNER_RIGHTS@ reads an ACL, makes nothing of
 * the entry, and writes back what it understood: the entry is gone.  So the
 * ACL comes through two ports.  system.nfs4_acl is the old one: it does not
 * show the entries of principals RFC 8881 does not have (its table is in
 * 6.2.1.5), refuses them, and a write through it leaves the ones the file
 * has where they were.  system.nfs4_xdacl is the new one: the ALLOW and DENY
 * entries, all of them, set as given, in the form of the dacl of RFC 8881
 * 6.4.3.2 with its flag word in front.  RFC 8881 6.4.3.2 does the same with
 * automatic inheritance, which the acl attribute does not carry.  The name
 * of the new port is provisional.
 */
/* aclflag4 of RFC 8881 6.4.3.2; ACL_AUTO_INHERIT and so on are the same. */
#define	NFS4XDACL_FLAGS		(ACL_AUTO_INHERIT | ACL_PROTECTED | \
				ACL_DEFAULTED)

typedef enum {
	NFS4ACL_PORT_ACL,
	NFS4ACL_PORT_XDACL,
	NFS4ACL_PORT_XACL,	/* the acl with every principal */
	NFS4ACL_PORT_DACL,	/* RFC 8881 6.2.2, ALLOW and DENY */
	NFS4ACL_PORT_SACL,	/* RFC 8881 6.2.3, AUDIT and ALARM */
} nfs4acl_port_t;

/* The principals RFC 8881 6.2.1.5 does not have. */
static boolean_t
nfs4acl_ace_extended(const ace_t *ace)
{
	return ((ace->a_flags & (ACE_OWNER_RIGHTS|ACE_CREATOR)) != 0);
}

#ifndef HAVE_NFS4_ACL_XDACL
/*
 * 0 is not what RFC 8881 says: there the acl attribute returns every entry
 * (6.2.1) and an ACL is set as given (6.4.1.2).  It is deliberate, for the
 * reason above.  1 puts the entries back into system.nfs4_acl.  A kernel
 * that has the same switch for all filesystems is asked instead.
 */
static int zfs_nfs4acl_legacy_extended = 0;
#endif

static boolean_t
nfs4acl_port_hides(nfs4acl_port_t port, const ace_t *ace)
{
	/* RFC 8881 6.2.2: a dacl has ALLOW and DENY entries only. */
	if (port == NFS4ACL_PORT_XDACL)
		return (ace->a_type > ACE_ACCESS_DENIED_ACE_TYPE);
	/* 6.2.3: a sacl the AUDIT and ALARM ones, whatever the who. */
	if (port == NFS4ACL_PORT_SACL)
		return (ace->a_type <= ACE_ACCESS_DENIED_ACE_TYPE);
	if (port == NFS4ACL_PORT_DACL &&
	    ace->a_type > ACE_ACCESS_DENIED_ACE_TYPE)
		return (B_TRUE);
	if (!nfs4acl_ace_extended(ace) || port == NFS4ACL_PORT_XACL)
		return (B_FALSE);
#ifdef HAVE_NFS4_ACL_XDACL
	return (nfs4_acl_type_hides_extended(NFS4ACL_ACL));
#else
	return (zfs_nfs4acl_legacy_extended == 0);
#endif
}

/* The ACL of @ip as @port shows it.  The caller frees vsa_aclentp. */
static int
nfs4acl_port_get(struct inode *ip, nfs4acl_port_t port, vsecattr_t *vsec,
    cred_t *cr)
{
	fstrans_cookie_t cookie;
	ace_t *aces;
	int error, n = 0;

	vsec->vsa_mask = VSA_ACE | VSA_ACECNT | VSA_ACE_ALLTYPES |
	    VSA_ACE_ACLFLAGS;
	crhold(cr);
	cookie = spl_fstrans_mark();
	error = -zfs_getsecattr(ITOZ(ip), vsec, 0, cr);
	spl_fstrans_unmark(cookie);
	crfree(cr);
	if (error != 0)
		return (error);

	aces = vsec->vsa_aclentp;
	for (int i = 0; i < vsec->vsa_aclcnt; i++)
		if (!nfs4acl_port_hides(port, &aces[i]))
			aces[n++] = aces[i];
	vsec->vsa_aclcnt = n;
	return (0);
}


/* The same entry, the INHERITED flag aside (RFC 8881 6.2.1.4.1). */
static boolean_t
nfs4acl_ace_same(const ace_t *a, const ace_t *b)
{
	return (a->a_type == b->a_type &&
	    a->a_access_mask == b->a_access_mask && a->a_who == b->a_who &&
	    ((a->a_flags ^ b->a_flags) & ~ACE_INHERITED_ACE) == 0);
}

/* An extended entry the port hid, standing after all it showed. */
#define	NFS4ACL_AT_TAIL(port, ace, seen, shown)				\
	(nfs4acl_port_hides(port, ace) && nfs4acl_ace_extended(ace) &&	\
	(shown) != 0 && (seen) == (shown))

/*
 * Set the ACL of @ip to what came through @port.  The entries the port does
 * not show stay: each as many of the other entries behind as it was, or at
 * the end if there are fewer now.  That is a count and not a comparison, so
 * writing back what was read changes nothing, and nothing is guessed from
 * what the caller changed.  The inode lock the caller holds keeps the ACL
 * still between the read and the write.  Frees vsa_aclentp.
 */
static int
nfs4acl_port_set(struct inode *ip, nfs4acl_port_t port, vsecattr_t *vsec,
    cred_t *cr)
{
	int shown = 0, seen;
	boolean_t same, between = B_FALSE;
	vsecattr_t cur = {
		.vsa_mask = VSA_ACE | VSA_ACECNT | VSA_ACE_ALLTYPES |
		    VSA_ACE_ACLFLAGS
	};
	ace_t *aces = vsec->vsa_aclentp, *old, *new;
	fstrans_cookie_t cookie;
	int error, kept = 0, i, j = 0, n = 0;

	for (i = 0; i < vsec->vsa_aclcnt; i++) {
		/* The who is in a_flags as well by now. */
		error = nfs4acl_ace_check(aces[i].a_type,
		    aces[i].a_flags & NFS4ACL_FLAGS, aces[i].a_access_mask);
		if (error != 0)
			goto out;
		if (nfs4acl_port_hides(port, &aces[i])) {
			error = -EINVAL;
			goto out;
		}
	}

	/*
	 * draft-ietf-nfsv4-acls-update-06 5.2 (L1612-1631): an empty ACL is
	 * no ACL, not one that denies everything.  Without an ACL the mode
	 * says who may do what, so the ACEs are what the mode makes.  An
	 * empty sacl simply leaves no AUDIT or ALARM ACE.
	 */
	if (vsec->vsa_aclcnt == 0 && port != NFS4ACL_PORT_SACL) {
		if (vsec->vsa_aclentsz != 0)
			kmem_free(vsec->vsa_aclentp, vsec->vsa_aclentsz);
		aces = kmem_zalloc(6 * sizeof (ace_t), KM_SLEEP);
		vsec->vsa_aclcnt = zfs_acl_trivial_aces(ITOZ(ip)->z_mode,
		    S_ISDIR(ip->i_mode), aces);
		vsec->vsa_aclentp = aces;
		vsec->vsa_aclentsz = 6 * sizeof (ace_t);
	}

	crhold(cr);
	cookie = spl_fstrans_mark();
	/* Read as the file system: the caller's right to is not at issue. */
	error = -zfs_getsecattr(ITOZ(ip), &cur, ATTR_NOACLCHECK, cr);
	if (error != 0)
		goto unmark;
	old = cur.vsa_aclentp;
	for (i = 0; i < cur.vsa_aclcnt; i++)
		kept += nfs4acl_port_hides(port, &old[i]);

	/*
	 * Where the caller added or removed entries, an extended entry kept
	 * behind as many as stood before it moves among the others, and the
	 * ACL, evaluated entry by entry, then says something no one asked
	 * for.  One that stood before all the others stays before all, one
	 * after all after all.  One between them has no such place: unless
	 * the caller wrote what it was shown, the write is refused and the
	 * ACL left as it is (decided 2026-12-11).
	 */
	shown = cur.vsa_aclcnt - kept;
	same = (vsec->vsa_aclcnt == shown);
	for (i = 0, seen = 0; i < cur.vsa_aclcnt; i++) {
		if (!nfs4acl_port_hides(port, &old[i])) {
			if (same && !nfs4acl_ace_same(&old[i], &aces[seen]))
				same = B_FALSE;
			seen++;
		} else if (nfs4acl_ace_extended(&old[i]) && seen != 0 &&
		    seen != shown &&
		    old[i].a_type <= ACE_ACCESS_DENIED_ACE_TYPE &&
		    old[i].a_access_mask != 0) {
			between = B_TRUE;
		}
	}
	if (between && !same) {
		kmem_free(cur.vsa_aclentp, cur.vsa_aclentsz);
		error = -EACCES;
		goto unmark;
	}

	/*
	 * 8.2.3 (L4621-4626): a SETATTR of the acl sets ACL4_PROTECTED.  The
	 * ACL is no longer the one a create made up, either.  A sacl does
	 * not set the flags, which ZFS keeps once for the whole ACL: the
	 * dacl's, as the xdacl's, are the ones given.
	 */
	if (port == NFS4ACL_PORT_ACL || port == NFS4ACL_PORT_XACL) {
		vsec->vsa_aclflags = (cur.vsa_aclflags & ~ACL_DEFAULTED) |
		    ACL_PROTECTED;
		vsec->vsa_mask |= VSA_ACE_ACLFLAGS;
	} else if (port == NFS4ACL_PORT_SACL) {
		vsec->vsa_mask &= ~VSA_ACE_ACLFLAGS;
	}
	if (kept != 0) {
		new = kmem_zalloc((vsec->vsa_aclcnt + kept) * sizeof (ace_t),
		    KM_SLEEP);
		for (i = 0, seen = 0; i < cur.vsa_aclcnt; i++) {
			if (!nfs4acl_port_hides(port, &old[i])) {
				seen++;
				if (j < vsec->vsa_aclcnt)
					new[n++] = aces[j++];
			} else if (!NFS4ACL_AT_TAIL(port, &old[i], seen,
			    shown)) {
				new[n++] = old[i];
			}
		}
		while (j < vsec->vsa_aclcnt)
			new[n++] = aces[j++];
		for (i = 0, seen = 0; i < cur.vsa_aclcnt; i++) {
			if (!nfs4acl_port_hides(port, &old[i]))
				seen++;
			else if (NFS4ACL_AT_TAIL(port, &old[i], seen, shown))
				new[n++] = old[i];
		}
		if (vsec->vsa_aclentsz != 0)
			kmem_free(aces, vsec->vsa_aclentsz);
		vsec->vsa_aclentp = new;
		vsec->vsa_aclcnt = n;
		vsec->vsa_aclentsz = n * sizeof (ace_t);
	}
	kmem_free(cur.vsa_aclentp, cur.vsa_aclentsz);

	if (vsec->vsa_aclcnt == 0)
		error = -EINVAL;
	else if (vsec->vsa_aclcnt > MAX_ACL_ENTRIES)
		error = -E2BIG;
	else
		error = -zfs_setsecattr(ITOZ(ip), vsec, 0, cr);

	/*
	 * Something that does not know OWNER_RIGHTS@ has rewritten an ACL
	 * that has it.  The entry is where it was, but whoever looks after
	 * the dataset may want to know such a program is at work on it: a
	 * backup made by one does not hold these entries.  Say it once for
	 * each mount.
	 */
	if (error == 0 && kept != 0 && port == NFS4ACL_PORT_ACL &&
	    atomic_cas_32(&ITOZSB(ip)->z_acl_kept_noted, 0, 1) == 0) {
		char *name = kmem_alloc(ZFS_MAX_DATASET_NAME_LEN, KM_SLEEP);

		dmu_objset_name(ITOZSB(ip)->z_os, name);
		cmn_err(CE_NOTE, "%s: an ACL was set through "
		    "system.nfs4_acl, which does not carry OWNER_RIGHTS@; "
		    "the entries for it were kept in place (said once per "
		    "mount)", name);
		kmem_free(name, ZFS_MAX_DATASET_NAME_LEN);
	}
unmark:
	spl_fstrans_unmark(cookie);
	crfree(cr);
out:
	if (vsec->vsa_aclentsz != 0)
		kmem_free(vsec->vsa_aclentp, vsec->vsa_aclentsz);
	return (error);
}

#ifndef HAVE_IOPS_NFS4_ACL
static int
__zpl_xattr_nfs4acl_list(struct inode *ip, char *list, size_t list_size,
    const char *name, size_t name_len)
{
	(void) list, (void) list_size, (void) name, (void) name_len;
	return (ITOZSB(ip)->z_acl_type == ZFS_ACLTYPE_NFSV4);
}
ZPL_XATTR_LIST_WRAPPER(zpl_xattr_nfs4acl_list);

static int
nfs4acl_who(const ace_t *ace, char *who)
{
	switch (ace->a_flags & ACE_TYPE_FLAGS) {
	case ACE_OWNER:
		if (ace->a_flags & ACE_OWNER_RIGHTS)
			return (scnprintf(who, NFS4ACL_WHO_MAX,
			    NFS4ACL_OWNER_RIGHTS));
		if (ace->a_flags & ACE_CREATOR)
			return (scnprintf(who, NFS4ACL_WHO_MAX,
			    NFS4ACL_CREATOR_OWNER));
		return (scnprintf(who, NFS4ACL_WHO_MAX, "OWNER@"));
	case ACE_GROUP | ACE_IDENTIFIER_GROUP:
		if (ace->a_flags & ACE_CREATOR)
			return (scnprintf(who, NFS4ACL_WHO_MAX,
			    NFS4ACL_CREATOR_GROUP));
		return (scnprintf(who, NFS4ACL_WHO_MAX, "GROUP@"));
	case ACE_EVERYONE:
		return (scnprintf(who, NFS4ACL_WHO_MAX, "EVERYONE@"));
	case ACE_IDENTIFIER_GROUP:
		return (scnprintf(who, NFS4ACL_WHO_MAX, "%u",
		    from_kgid_munged(current_user_ns(),
		    SGID_TO_KGID(ace->a_who))));
	case 0:
		return (scnprintf(who, NFS4ACL_WHO_MAX, "%u",
		    from_kuid_munged(current_user_ns(),
		    SUID_TO_KUID(ace->a_who))));
	default:
		return (-EINVAL);
	}
}

#endif /* !HAVE_IOPS_NFS4_ACL */

/* RFC 8881 6.2.1.5: ACE4_IDENTIFIER_GROUP is zero on special identifiers. */
static uint32_t
nfs4acl_flags(const ace_t *ace)
{
	uint32_t flags = ace->a_flags & NFS4ACL_FLAGS;

	if (ace->a_flags & (ACE_OWNER | ACE_GROUP | ACE_EVERYONE))
		flags &= ~ACE_IDENTIFIER_GROUP;
	return (flags);
}

#ifndef HAVE_IOPS_NFS4_ACL
static void
nfs4acl_put(char **p, uint32_t val)
{
	__be32 be = cpu_to_be32(val);

	memcpy(*p, &be, sizeof (be));
	*p += sizeof (be);
}

static uint32_t
nfs4acl_get(const char **p)
{
	__be32 be;

	memcpy(&be, *p, sizeof (be));
	*p += sizeof (be);
	return (be32_to_cpu(be));
}

static int
nfs4acl_xattr_get(struct inode *ip, nfs4acl_port_t port, const char *name,
    void *buffer, size_t size)
{
	vsecattr_t vsec = { 0 };
	char who[NFS4ACL_WHO_MAX];
	const ace_t *aces;
	size_t len = port == NFS4ACL_PORT_XDACL ? 8 : 4;
	char *p = buffer;
	int error, n;

	if (strcmp(name, "") != 0)
		return (-EINVAL);
	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_NFSV4)
		return (-EOPNOTSUPP);

	error = nfs4acl_port_get(ip, port, &vsec, CRED());
	if (error != 0)
		return (error);

	aces = vsec.vsa_aclentp;
	for (int i = 0; i < vsec.vsa_aclcnt; i++) {
		if ((n = nfs4acl_who(&aces[i], who)) < 0) {
			error = n;
			goto out;
		}
		len += 4 * sizeof (uint32_t) + roundup(n, 4);
	}

	if (size == 0) {
		error = len;
		goto out;
	}
	if (len > size) {
		error = -ERANGE;
		goto out;
	}

	if (port == NFS4ACL_PORT_XDACL)
		nfs4acl_put(&p, vsec.vsa_aclflags & NFS4XDACL_FLAGS);
	nfs4acl_put(&p, vsec.vsa_aclcnt);
	for (int i = 0; i < vsec.vsa_aclcnt; i++) {
		n = nfs4acl_who(&aces[i], who);
		nfs4acl_put(&p, aces[i].a_type);
		nfs4acl_put(&p, nfs4acl_flags(&aces[i]));
		nfs4acl_put(&p, aces[i].a_access_mask);
		nfs4acl_put(&p, n);
		memset(p, 0, roundup(n, 4));
		memcpy(p, who, n);
		p += roundup(n, 4);
	}
	error = len;
out:
	kmem_free(vsec.vsa_aclentp, vsec.vsa_aclentsz);
	return (error);
}

static int
__zpl_xattr_nfs4acl_get(struct inode *ip, const char *name, void *buffer,
    size_t size)
{
	return (nfs4acl_xattr_get(ip, NFS4ACL_PORT_ACL, name, buffer, size));
}
ZPL_XATTR_GET_WRAPPER(zpl_xattr_nfs4acl_get);

static int
__zpl_xattr_nfs4xdacl_get(struct inode *ip, const char *name, void *buffer,
    size_t size)
{
	return (nfs4acl_xattr_get(ip, NFS4ACL_PORT_XDACL, name, buffer, size));
}
ZPL_XATTR_GET_WRAPPER(zpl_xattr_nfs4xdacl_get);

static int
nfs4acl_parse_who(const char *who, uint32_t len, ace_t *ace)
{
	char num[NFS4ACL_WHO_MAX];
	uint32_t id;

	if (len == 6 && memcmp(who, "OWNER@", 6) == 0) {
		ace->a_flags = (ace->a_flags & ~ACE_IDENTIFIER_GROUP) |
		    ACE_OWNER;
		ace->a_who = -1;
		return (0);
	}
	if (len == sizeof (NFS4ACL_OWNER_RIGHTS) - 1 &&
	    memcmp(who, NFS4ACL_OWNER_RIGHTS, len) == 0) {
		ace->a_flags = (ace->a_flags & ~ACE_IDENTIFIER_GROUP) |
		    ACE_OWNER | ACE_OWNER_RIGHTS;
		ace->a_who = -1;
		return (0);
	}
	if (len == 6 && memcmp(who, "GROUP@", 6) == 0) {
		ace->a_flags |= ACE_GROUP | ACE_IDENTIFIER_GROUP;
		ace->a_who = -1;
		return (0);
	}
	if (len == sizeof (NFS4ACL_CREATOR_OWNER) - 1 &&
	    memcmp(who, NFS4ACL_CREATOR_OWNER, len) == 0) {
		ace->a_flags = (ace->a_flags & ~ACE_IDENTIFIER_GROUP) |
		    ACE_OWNER | ACE_CREATOR;
		ace->a_who = -1;
		return (0);
	}
	if (len == sizeof (NFS4ACL_CREATOR_GROUP) - 1 &&
	    memcmp(who, NFS4ACL_CREATOR_GROUP, len) == 0) {
		ace->a_flags |= ACE_GROUP | ACE_IDENTIFIER_GROUP | ACE_CREATOR;
		ace->a_who = -1;
		return (0);
	}
	if (len == 9 && memcmp(who, "EVERYONE@", 9) == 0) {
		ace->a_flags = (ace->a_flags & ~ACE_IDENTIFIER_GROUP) |
		    ACE_EVERYONE;
		ace->a_who = -1;
		return (0);
	}

	if (len == 0 || len >= sizeof (num))
		return (-EINVAL);
	memcpy(num, who, len);
	num[len] = '\0';
	if (kstrtou32(num, 10, &id) != 0)
		return (-EINVAL);

	if (ace->a_flags & ACE_IDENTIFIER_GROUP) {
		kgid_t gid = make_kgid(current_user_ns(), id);

		if (!gid_valid(gid))
			return (-EINVAL);
		ace->a_who = KGID_TO_SGID(gid);
	} else {
		kuid_t uid = make_kuid(current_user_ns(), id);

		if (!uid_valid(uid))
			return (-EINVAL);
		ace->a_who = KUID_TO_SUID(uid);
	}
	return (0);
}

static int
nfs4acl_parse(const char *p, size_t size, ace_t *aces, uint32_t count)
{
	for (uint32_t i = 0; i < count; i++) {
		uint32_t len, pad;
		int error;

		if (size < 4 * sizeof (uint32_t))
			return (-EINVAL);
		aces[i].a_type = nfs4acl_get(&p);
		aces[i].a_flags = nfs4acl_get(&p);
		aces[i].a_access_mask = nfs4acl_get(&p);
		len = nfs4acl_get(&p);
		size -= 4 * sizeof (uint32_t);

		if ((error = nfs4acl_ace_check(aces[i].a_type,
		    aces[i].a_flags, aces[i].a_access_mask)) != 0)
			return (error);
		if (len >= NFS4ACL_WHO_MAX)
			return (-EINVAL);
		pad = roundup(len, 4);
		if (size < pad)
			return (-EINVAL);
		if ((error = nfs4acl_parse_who(p, len, &aces[i])) != 0)
			return (error);
		p += pad;
		size -= pad;
	}
	return (size == 0 ? 0 : -EINVAL);
}

static int
nfs4acl_xattr_set(zidmap_t *idmap, struct inode *ip, nfs4acl_port_t port,
    const char *name, const void *value, size_t size)
{
	vsecattr_t vsec = { .vsa_mask = VSA_ACE };
	const char *p = value;
	uint32_t count;
	int error;

	if (strcmp(name, "") != 0)
		return (-EINVAL);
	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_NFSV4 || value == NULL ||
	    idmap != zfs_init_idmap)
		return (-EOPNOTSUPP);
	if (port == NFS4ACL_PORT_XDACL) {
		if (size < sizeof (uint32_t))
			return (-EINVAL);
		vsec.vsa_aclflags = nfs4acl_get(&p);
		if (vsec.vsa_aclflags & ~NFS4XDACL_FLAGS)
			return (-EINVAL);
		vsec.vsa_mask |= VSA_ACE_ACLFLAGS;
		size -= sizeof (uint32_t);
	}
	if (size < sizeof (uint32_t))
		return (-EINVAL);

	count = nfs4acl_get(&p);
	if (count > MAX_ACL_ENTRIES)
		return (-E2BIG);

	/* With nothing left to keep, an empty ACL is refused further on. */
	vsec.vsa_aclcnt = count;
	vsec.vsa_aclentsz = count * sizeof (ace_t);
	if (count != 0)
		vsec.vsa_aclentp = kmem_zalloc(vsec.vsa_aclentsz, KM_SLEEP);

	error = nfs4acl_parse(p, size - sizeof (uint32_t), vsec.vsa_aclentp,
	    count);
	if (error != 0) {
		if (count != 0)
			kmem_free(vsec.vsa_aclentp, vsec.vsa_aclentsz);
		return (error);
	}
	return (nfs4acl_port_set(ip, port, &vsec, CRED()));
}

static int
__zpl_xattr_nfs4acl_set(zidmap_t *idmap, struct inode *ip, const char *name,
    const void *value, size_t size, int flags)
{
	(void) flags;
	return (nfs4acl_xattr_set(idmap, ip, NFS4ACL_PORT_ACL, name, value,
	    size));
}
ZPL_XATTR_SET_WRAPPER(zpl_xattr_nfs4acl_set);

static int
__zpl_xattr_nfs4xdacl_set(zidmap_t *idmap, struct inode *ip, const char *name,
    const void *value, size_t size, int flags)
{
	(void) flags;
	return (nfs4acl_xattr_set(idmap, ip, NFS4ACL_PORT_XDACL, name, value,
	    size));
}
ZPL_XATTR_SET_WRAPPER(zpl_xattr_nfs4xdacl_set);

#else
/* The port an ACL type of the kernel comes through, if ZFS has it. */
static boolean_t
nfs4acl_type_port(enum nfs4_acl_type type, nfs4acl_port_t *port)
{
	switch (type) {
	case NFS4ACL_ACL:
		*port = NFS4ACL_PORT_ACL;
		return (B_TRUE);
#ifdef HAVE_NFS4_ACL_CHOICE
	case NFS4ACL_DACL:
		*port = NFS4ACL_PORT_DACL;
		return (B_TRUE);
	case NFS4ACL_SACL:
		*port = NFS4ACL_PORT_SACL;
		return (B_TRUE);
#endif
#ifdef HAVE_NFS4_ACL_XDACL
	case NFS4ACL_XDACL:
		*port = NFS4ACL_PORT_XDACL;
		return (B_TRUE);
#endif
#ifdef HAVE_NFS4_ACL_XACL
	case NFS4ACL_XACL:
		*port = NFS4ACL_PORT_XACL;
		return (B_TRUE);
#endif
	default:
		return (B_FALSE);
	}
}

struct nfs4_acl *
zpl_get_nfs4_acl(struct dentry *dentry, enum nfs4_acl_type type)
{
	vsecattr_t vsec = { 0 };
	struct inode *ip = d_inode(dentry);
	struct nfs4_acl *acl;
	nfs4acl_port_t port;
	const ace_t *aces;
	int error;

	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_NFSV4 ||
	    !nfs4acl_type_port(type, &port))
		return (ERR_PTR(-EOPNOTSUPP));

	error = nfs4acl_port_get(ip, port, &vsec, CRED());
	if (error != 0)
		return (ERR_PTR(error));

	/* The caller frees this with kfree(), so not kmem_alloc(). */
	acl = kzalloc(struct_size(acl, aces, vsec.vsa_aclcnt), GFP_KERNEL);
	if (acl == NULL) {
		acl = ERR_PTR(-ENOMEM);
		goto out;
	}
	if (port != NFS4ACL_PORT_ACL && port != NFS4ACL_PORT_XACL)
		acl->flag = vsec.vsa_aclflags & NFS4XDACL_FLAGS;
	acl->naces = vsec.vsa_aclcnt;
	aces = vsec.vsa_aclentp;
	for (int i = 0; i < vsec.vsa_aclcnt; i++) {
		struct nfs4_ace *ace = &acl->aces[i];

		ace->type = aces[i].a_type;
		ace->flag = nfs4acl_flags(&aces[i]);
		ace->access_mask = aces[i].a_access_mask;
		switch (aces[i].a_flags & ACE_TYPE_FLAGS) {
		case ACE_OWNER:
			ace->whotype = NFS4_ACL_WHO_OWNER;
#ifdef HAVE_NFS4_ACL_WHO_CREATOR
			if (aces[i].a_flags & ACE_CREATOR) {
				ace->whotype = NFS4_ACL_WHO_CREATOR_OWNER;
				break;
			}
#endif
			if (!(aces[i].a_flags & ACE_OWNER_RIGHTS))
				break;
#ifdef HAVE_NFS4_ACL_WHO_OWNER_RIGHTS
			ace->whotype = NFS4_ACL_WHO_OWNER_RIGHTS;
#else
			/*
			 * This kernel has no such principal.  Shown as
			 * OWNER@ it would be written back as one, so give
			 * the name, which zpl_set_nfs4_acl() refuses.
			 */
			ace->whotype = NFS4_ACL_WHO_STRING;
			ace->who_str = NFS4ACL_OWNER_RIGHTS;
			ace->who_strlen = sizeof (NFS4ACL_OWNER_RIGHTS) - 1;
#endif
			break;
		case ACE_GROUP | ACE_IDENTIFIER_GROUP:
			ace->whotype = NFS4_ACL_WHO_GROUP;
#ifdef HAVE_NFS4_ACL_WHO_CREATOR
			if (aces[i].a_flags & ACE_CREATOR)
				ace->whotype = NFS4_ACL_WHO_CREATOR_GROUP;
#endif
			break;
		case ACE_EVERYONE:
			ace->whotype = NFS4_ACL_WHO_EVERYONE;
			break;
		case ACE_IDENTIFIER_GROUP:
			ace->whotype = NFS4_ACL_WHO_NAMED;
			ace->who_gid = SGID_TO_KGID(aces[i].a_who);
			break;
		case 0:
			ace->whotype = NFS4_ACL_WHO_NAMED;
			ace->who_uid = SUID_TO_KUID(aces[i].a_who);
			break;
		default:
			kfree(acl);
			acl = ERR_PTR(-EINVAL);
			goto out;
		}
	}
out:
	kmem_free(vsec.vsa_aclentp, vsec.vsa_aclentsz);
	return (acl);
}

#ifdef HAVE_NFS4_ACL_CHOICE
/*
 * What the attribute ACL_Choice of draft-ietf-nfsv4-acls-update-06 5.9 says
 * of this dataset.  The bits and the data items are those of 5.9.2 and
 * 5.9.3; each is chosen by what the code here does.
 */
int
zpl_get_nfs4_acl_choice(struct dentry *dentry, struct nfs4_acl_choice *c)
{
	zfsvfs_t *zfsvfs = ITOZSB(d_inode(dentry));
	uint32_t valid = ACE_ALL_PERMS & ~ACE_SACL_ACCESS;
	uint32_t stored = ACE_SACL_ACCESS | ACE_SYNCHRONIZE;
	boolean_t extended = spa_feature_is_enabled(
	    dmu_objset_spa(zfsvfs->z_os), SPA_FEATURE_ACL_OWNER_RIGHTS);

	if (zfsvfs->z_acl_type != ZFS_ACLTYPE_NFSV4)
		return (-EOPNOTSUPP);
	if (zfs_acl_ext_attrs_old) {
		valid &= ~(ACE_READ_EXT_ATTRS | ACE_WRITE_EXT_ATTRS);
		stored |= ACE_READ_EXT_ATTRS | ACE_WRITE_EXT_ATTRS;
	}

	/* 10.7.1 (L9030-9067): what a chmod does to the ACL */
	switch (zfsvfs->z_acl_mode) {
	case ZFS_ACL_DISCARD:
		c->bits |= BIT(ACC4BN_SMJUST3);
		break;
	case ZFS_ACL_FULL:
		c->bits |= BIT(ACC4BN_SMFULL);
		break;
	default:
		c->bits |= BIT(ACC4BN_SMOLD);
		break;
	}
	/* 8.4.2 (L7866-7869): FILE, DIRECTORY, NO_PROPAGATE, INHERIT_ONLY */
	if (zfsvfs->z_acl_inherit != ZFS_ACL_DISCARD)
		c->bits |= BIT(ACC4BN_INHFULL);
	/* 8.3.6 and zpl_permission(): APPEND_DATA apart from WRITE_DATA */
	c->bits |= BIT(ACC4BN_SEPFWX);
	/* 8.3.20: zfs_zaccess_delete() */
	c->bits |= BIT(zfs_acl_delete_old ? ACC4BN_SVTXOLD :
	    ACC4BN_SVTX);
	/* 8.4.3.1 (L8217-8221): the ACEs can be set under the feature */
	if (extended)
		c->bits |= BIT(ACC4BN_CRWHO) | BIT(ACC4BN_ORIGHTSWHO);

	/*
	 * 8.3.15: the same for directories and other objects.  needed is
	 * what zfs_mode_compute() takes each mode bit from.  The owner gets
	 * ACE_READ_ACL and ACE_WRITE_ACL without an ACE, which OWNER_RIGHTS@
	 * takes away (zfs_zaccess_idmap()); ACE_READ_ATTRIBUTES,
	 * ACE_WRITE_ATTRIBUTES and ACE_WRITE_OWNER as well, which it does
	 * not, so they are not in defown.  defall is what someone no ACE
	 * names is let do, as measured over NFS (st_draft06.py D6DA):
	 * GETATTR asks the file system nothing, so the attributes are read;
	 * zfs_zaccess_delete() lets an ACE_DELETE no ACE mentions pass.
	 * READ_ACL and WRITE_ATTRIBUTES are refused.  SYNCHRONIZE, which NFS
	 * cannot show, is not given: zfs_zaccess() asks
	 * secpolicy_vnode_chown() for it when no ACE allows it.
	 */
	c->dir.valid = c->ofo.valid = valid;
	c->dir.separate = c->ofo.separate = valid;
	c->dir.needed = c->ofo.needed =
	    ACE_READ_DATA | ACE_WRITE_DATA | ACE_EXECUTE;
	c->defown = ACE_READ_ACL | ACE_WRITE_ACL;
	c->defall = ACE_READ_ATTRIBUTES |
	    (zfs_acl_delete_old ? 0 : ACE_DELETE);

	/* 12.2: AUDIT and ALARM are kept, and nothing audits */
	c->storeua_types = BIT(ACE_SYSTEM_AUDIT_ACE_TYPE) |
	    BIT(ACE_SYSTEM_ALARM_ACE_TYPE);
	c->storeua_flags = ACE_SUCCESSFUL_ACCESS_ACE_FLAG |
	    ACE_FAILED_ACCESS_ACE_FLAG;
	c->storeua_mask = stored;

	/* 8.1.2: one bit for each type */
	c->tsupp = BIT(ACE_ACCESS_ALLOWED_ACE_TYPE) |
	    BIT(ACE_ACCESS_DENIED_ACE_TYPE) |
	    BIT(ACE_SYSTEM_AUDIT_ACE_TYPE) | BIT(ACE_SYSTEM_ALARM_ACE_TYPE);

	/* 12.3: nfsd asks for APPEND_DATA where a WRITE starts at EOF */
	c->winsa_how = A4A_WINPOB;
	c->winsa_pt = A4PT_ATEND;

	/*
	 * 12.4: any ACL of up to MAX_ACL_ENTRIES ACEs is stored, and none
	 * longer; ZFS sets no limit on what is fetched.
	 */
	c->acl.guar = c->acl.rout = MAX_ACL_ENTRIES;
	c->dacl = c->sacl = c->acl;
	return (0);
}
#endif

int
zpl_set_nfs4_acl(struct dentry *dentry, enum nfs4_acl_type type,
    const struct nfs4_acl *acl)
{
	vsecattr_t vsec = { .vsa_mask = VSA_ACE };
	struct inode *ip = d_inode(dentry);
	nfs4acl_port_t port;
	ace_t *aces = NULL;
	int error = 0;

	if (ITOZSB(ip)->z_acl_type != ZFS_ACLTYPE_NFSV4 ||
	    !nfs4acl_type_port(type, &port))
		return (-EOPNOTSUPP);
	if (acl->naces > MAX_ACL_ENTRIES)
		return (-E2BIG);
	if (port != NFS4ACL_PORT_ACL && port != NFS4ACL_PORT_XACL) {
		if (acl->flag & ~NFS4XDACL_FLAGS)
			return (-EINVAL);
		vsec.vsa_aclflags = acl->flag;
		vsec.vsa_mask |= VSA_ACE_ACLFLAGS;
	}

	/* With nothing left to keep, an empty ACL is refused further on. */
	vsec.vsa_aclcnt = acl->naces;
	vsec.vsa_aclentsz = acl->naces * sizeof (ace_t);
	if (acl->naces != 0)
		aces = kmem_zalloc(vsec.vsa_aclentsz, KM_SLEEP);
	vsec.vsa_aclentp = aces;

	for (int i = 0; i < acl->naces && error == 0; i++) {
		const struct nfs4_ace *ace = &acl->aces[i];

		aces[i].a_type = ace->type;
		aces[i].a_flags = ace->flag;
		aces[i].a_access_mask = ace->access_mask;
		aces[i].a_who = -1;
		if ((error = nfs4acl_ace_check(ace->type, ace->flag,
		    ace->access_mask)) != 0)
			break;
		switch (ace->whotype) {
		case NFS4_ACL_WHO_OWNER:
			aces[i].a_flags |= ACE_OWNER;
			break;
#ifdef HAVE_NFS4_ACL_WHO_OWNER_RIGHTS
		case NFS4_ACL_WHO_OWNER_RIGHTS:
			aces[i].a_flags |= ACE_OWNER | ACE_OWNER_RIGHTS;
			break;
#endif
#ifdef HAVE_NFS4_ACL_WHO_CREATOR
		case NFS4_ACL_WHO_CREATOR_OWNER:
			aces[i].a_flags |= ACE_OWNER | ACE_CREATOR;
			break;
		case NFS4_ACL_WHO_CREATOR_GROUP:
			aces[i].a_flags |= ACE_GROUP | ACE_IDENTIFIER_GROUP |
			    ACE_CREATOR;
			break;
#endif
		case NFS4_ACL_WHO_GROUP:
			aces[i].a_flags |= ACE_GROUP | ACE_IDENTIFIER_GROUP;
			break;
		case NFS4_ACL_WHO_EVERYONE:
			aces[i].a_flags |= ACE_EVERYONE;
			break;
		case NFS4_ACL_WHO_NAMED:
			if (ace->flag & ACE_IDENTIFIER_GROUP)
				aces[i].a_who = KGID_TO_SGID(ace->who_gid);
			else
				aces[i].a_who = KUID_TO_SUID(ace->who_uid);
			break;
		default:
			/* An ACE on disk names a number. */
			error = -EINVAL;
			break;
		}
	}
	if (error != 0) {
		if (acl->naces != 0)
			kmem_free(aces, vsec.vsa_aclentsz);
		return (error);
	}
	return (nfs4acl_port_set(ip, port, &vsec, CRED()));
}
#endif /* HAVE_IOPS_NFS4_ACL */

#ifndef HAVE_IOPS_NFS4_ACL
static xattr_handler_t zpl_xattr_nfs4acl_handler = {
	.name	= NFS4ACL_XATTR,
	.list	= zpl_xattr_nfs4acl_list,
	.get	= zpl_xattr_nfs4acl_get,
	.set	= zpl_xattr_nfs4acl_set,
};

static xattr_handler_t zpl_xattr_nfs4xdacl_handler = {
	.name	= NFS4XDACL_XATTR,
	.list	= zpl_xattr_nfs4acl_list,
	.get	= zpl_xattr_nfs4xdacl_get,
	.set	= zpl_xattr_nfs4xdacl_set,
};
#endif

xattr_handler_t *zpl_xattr_handlers[] = {
	&zpl_xattr_security_handler,
	&zpl_xattr_trusted_handler,
	&zpl_xattr_user_handler,
#ifdef CONFIG_FS_POSIX_ACL
	&zpl_xattr_acl_access_handler,
	&zpl_xattr_acl_default_handler,
#endif /* CONFIG_FS_POSIX_ACL */
#ifndef HAVE_IOPS_NFS4_ACL
	&zpl_xattr_nfs4acl_handler,
	&zpl_xattr_nfs4xdacl_handler,
#endif
	NULL
};

static const struct xattr_handler *
zpl_xattr_handler(const char *name)
{
	if (strncmp(name, XATTR_USER_PREFIX,
	    XATTR_USER_PREFIX_LEN) == 0)
		return (&zpl_xattr_user_handler);

	if (strncmp(name, XATTR_TRUSTED_PREFIX,
	    XATTR_TRUSTED_PREFIX_LEN) == 0)
		return (&zpl_xattr_trusted_handler);

	if (strncmp(name, XATTR_SECURITY_PREFIX,
	    XATTR_SECURITY_PREFIX_LEN) == 0)
		return (&zpl_xattr_security_handler);

#ifdef CONFIG_FS_POSIX_ACL
	if (strncmp(name, XATTR_NAME_POSIX_ACL_ACCESS,
	    sizeof (XATTR_NAME_POSIX_ACL_ACCESS)) == 0)
		return (&zpl_xattr_acl_access_handler);

	if (strncmp(name, XATTR_NAME_POSIX_ACL_DEFAULT,
	    sizeof (XATTR_NAME_POSIX_ACL_DEFAULT)) == 0)
		return (&zpl_xattr_acl_default_handler);
#endif /* CONFIG_FS_POSIX_ACL */

#ifndef HAVE_IOPS_NFS4_ACL
	if (strcmp(name, NFS4ACL_XATTR) == 0)
		return (&zpl_xattr_nfs4acl_handler);
	if (strcmp(name, NFS4XDACL_XATTR) == 0)
		return (&zpl_xattr_nfs4xdacl_handler);
#endif

	return (NULL);
}

static enum xattr_permission
zpl_xattr_permission(xattr_filldir_t *xf, const char *name, int name_len)
{
	const struct xattr_handler *handler;
	struct dentry *d __maybe_unused = xf->dentry;
	enum xattr_permission perm = XAPERM_ALLOW;

	handler = zpl_xattr_handler(name);
	if (handler == NULL) {
		/* Do not expose FreeBSD system namespace xattrs. */
		if (ZFS_XA_NS_PREFIX_MATCH(FREEBSD, name))
			return (XAPERM_DENY);
		/*
		 * Anything that doesn't match a known namespace gets put in the
		 * user namespace for compatibility with other platforms.
		 */
		perm = XAPERM_COMPAT;
		handler = &zpl_xattr_user_handler;
	}

	if (handler->list) {
		if (!handler->list(d))
			return (XAPERM_DENY);
	}

	return (perm);
}

#ifdef CONFIG_FS_POSIX_ACL

struct acl_rel_struct {
	struct acl_rel_struct *next;
	struct posix_acl *acl;
	clock_t time;
};

#define	ACL_REL_GRACE	(60*HZ)
#define	ACL_REL_WINDOW	(1*HZ)
#define	ACL_REL_SCHED	(ACL_REL_GRACE+ACL_REL_WINDOW)

/*
 * Lockless multi-producer single-consumer fifo list.
 * Nodes are added to tail and removed from head. Tail pointer is our
 * synchronization point. It always points to the next pointer of the last
 * node, or head if list is empty.
 */
static struct acl_rel_struct *acl_rel_head = NULL;
static struct acl_rel_struct **acl_rel_tail = &acl_rel_head;

static void
zpl_posix_acl_free(void *arg)
{
	struct acl_rel_struct *freelist = NULL;
	struct acl_rel_struct *a;
	clock_t new_time;
	boolean_t refire = B_FALSE;

	ASSERT3P(acl_rel_head, !=, NULL);
	while (acl_rel_head) {
		a = acl_rel_head;
		if (ddi_get_lbolt() - a->time >= ACL_REL_GRACE) {
			/*
			 * If a is the last node we need to reset tail, but we
			 * need to use cmpxchg to make sure it is still the
			 * last node.
			 */
			if (acl_rel_tail == &a->next) {
				acl_rel_head = NULL;
				if (cmpxchg(&acl_rel_tail, &a->next,
				    &acl_rel_head) == &a->next) {
					ASSERT0P(a->next);
					a->next = freelist;
					freelist = a;
					break;
				}
			}
			/*
			 * a is not last node, make sure next pointer is set
			 * by the adder and advance the head.
			 */
			while (READ_ONCE(a->next) == NULL)
				cpu_relax();
			acl_rel_head = a->next;
			a->next = freelist;
			freelist = a;
		} else {
			/*
			 * a is still in grace period. We are responsible to
			 * reschedule the free task, since adder will only do
			 * so if list is empty.
			 */
			new_time = a->time + ACL_REL_SCHED;
			refire = B_TRUE;
			break;
		}
	}

	if (refire)
		taskq_dispatch_delay(system_delay_taskq, zpl_posix_acl_free,
		    NULL, TQ_SLEEP, new_time);

	while (freelist) {
		a = freelist;
		freelist = a->next;
		kfree(a->acl);
		kmem_free(a, sizeof (struct acl_rel_struct));
	}
}

void
zpl_posix_acl_release_impl(struct posix_acl *acl)
{
	struct acl_rel_struct *a, **prev;

	a = kmem_alloc(sizeof (struct acl_rel_struct), KM_SLEEP);
	a->next = NULL;
	a->acl = acl;
	a->time = ddi_get_lbolt();
	/* atomically points tail to us and get the previous tail */
	prev = xchg(&acl_rel_tail, &a->next);
	ASSERT0P(*prev);
	*prev = a;
	/* if it was empty before, schedule the free task */
	if (prev == &acl_rel_head)
		taskq_dispatch_delay(system_delay_taskq, zpl_posix_acl_free,
		    NULL, TQ_SLEEP, ddi_get_lbolt() + ACL_REL_SCHED);
}
#endif

ZFS_MODULE_PARAM(zfs, zfs_, xattr_compat, INT, ZMOD_RW,
	"Use legacy ZFS xattr naming for writing new user namespace xattrs");

#ifndef HAVE_NFS4_ACL_XDACL
ZFS_MODULE_PARAM(zfs, zfs_, nfs4acl_legacy_extended, INT, ZMOD_RW,
	"Show and take OWNER_RIGHTS@ in system.nfs4_acl as well");
#endif
