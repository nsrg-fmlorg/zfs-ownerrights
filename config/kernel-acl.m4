dnl # SPDX-License-Identifier: CDDL-1.0
dnl #
dnl # 3.1 API change,
dnl # posix_acl_equiv_mode now wants an umode_t instead of a mode_t
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_POSIX_ACL_EQUIV_MODE_WANTS_UMODE_T], [
	ZFS_LINUX_TEST_SRC([posix_acl_equiv_mode], [
		#include <linux/fs.h>
		#include <linux/posix_acl.h>
	],[
		umode_t tmp;
		posix_acl_equiv_mode(NULL, &tmp);
	])
])

AC_DEFUN([ZFS_AC_KERNEL_POSIX_ACL_EQUIV_MODE_WANTS_UMODE_T], [
	AC_MSG_CHECKING([whether posix_acl_equiv_mode() wants umode_t])
	ZFS_LINUX_TEST_RESULT([posix_acl_equiv_mode], [
		AC_MSG_RESULT(yes)
	],[
		ZFS_LINUX_TEST_ERROR([posix_acl_equiv_mode()])
	])
])

dnl #
dnl # 7.0 API change
dnl # posix_acl_to_xattr() now allocates and returns the value.
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_POSIX_ACL_TO_XATTR_ALLOC], [
	ZFS_LINUX_TEST_SRC([posix_acl_to_xattr_alloc], [
		#include <linux/fs.h>
		#include <linux/posix_acl_xattr.h>
	], [
		struct user_namespace *ns = NULL;
		struct posix_acl *acl = NULL;
		size_t size = 0;
		gfp_t gfp = 0;
		void *xattr = NULL;
		xattr = posix_acl_to_xattr(ns, acl, &size, gfp);
	])
])

AC_DEFUN([ZFS_AC_KERNEL_POSIX_ACL_TO_XATTR_ALLOC], [
	AC_MSG_CHECKING([whether posix_acl_to_xattr() allocates its result]);
	ZFS_LINUX_TEST_RESULT([posix_acl_to_xattr_alloc], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_POSIX_ACL_TO_XATTR_ALLOC, 1,
		    [posix_acl_to_xattr() allocates its result])
	], [
		AC_MSG_RESULT(no)
	])
])

dnl #
dnl # 3.1 API change,
dnl # Check if inode_operations contains the function get_acl
dnl #
dnl # 5.15 API change,
dnl # Added the bool rcu argument to get_acl for rcu path walk.
dnl #
dnl # 6.2 API change,
dnl # get_acl() was renamed to get_inode_acl()
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_INODE_OPERATIONS_GET_ACL], [
	ZFS_LINUX_TEST_SRC([inode_operations_get_acl], [
		#include <linux/fs.h>

		static struct posix_acl *get_acl_fn(struct inode *inode, int type)
		    { return NULL; }

		static const struct inode_operations
		    iops __attribute__ ((unused)) = {
			.get_acl = get_acl_fn,
		};
	],[])

	ZFS_LINUX_TEST_SRC([inode_operations_get_acl_rcu], [
		#include <linux/fs.h>

		static struct posix_acl *get_acl_fn(struct inode *inode, int type,
		    bool rcu) { return NULL; }

		static const struct inode_operations
		    iops __attribute__ ((unused)) = {
			.get_acl = get_acl_fn,
		};
	],[])

	ZFS_LINUX_TEST_SRC([inode_operations_get_inode_acl], [
		#include <linux/fs.h>

		static struct posix_acl *get_inode_acl_fn(struct inode *inode, int type,
		    bool rcu) { return NULL; }

		static const struct inode_operations
		    iops __attribute__ ((unused)) = {
			.get_inode_acl = get_inode_acl_fn,
		};
	],[])
])

AC_DEFUN([ZFS_AC_KERNEL_INODE_OPERATIONS_GET_ACL], [
	AC_MSG_CHECKING([whether iops->get_acl() exists])
	ZFS_LINUX_TEST_RESULT([inode_operations_get_acl], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_GET_ACL, 1, [iops->get_acl() exists])
	],[
		ZFS_LINUX_TEST_RESULT([inode_operations_get_acl_rcu], [
			AC_MSG_RESULT(yes)
			AC_DEFINE(HAVE_GET_ACL_RCU, 1, [iops->get_acl() takes rcu])
		],[
			ZFS_LINUX_TEST_RESULT([inode_operations_get_inode_acl], [
				AC_MSG_RESULT(yes)
				AC_DEFINE(HAVE_GET_INODE_ACL, 1, [has iops->get_inode_acl()])
			],[
				ZFS_LINUX_TEST_ERROR([iops->get_acl() or iops->get_inode_acl()])
			])
		])
	])
])

dnl #
dnl # 5.12 API change,
dnl # set_acl() added a user_namespace* parameter first
dnl #
dnl # 6.2 API change,
dnl # set_acl() second paramter changed to a struct dentry *
dnl #
dnl # 6.3 API change,
dnl # set_acl() first parameter changed to struct mnt_idmap *
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_INODE_OPERATIONS_SET_ACL], [
	ZFS_LINUX_TEST_SRC([inode_operations_set_acl_mntidmap_dentry], [
		#include <linux/fs.h>

		static int set_acl_fn(struct mnt_idmap *idmap,
		    struct dentry *dent, struct posix_acl *acl,
		    int type) { return 0; }

		static const struct inode_operations
		    iops __attribute__ ((unused)) = {
			.set_acl = set_acl_fn,
		};
	],[])
	ZFS_LINUX_TEST_SRC([inode_operations_set_acl_userns_dentry], [
		#include <linux/fs.h>

		static int set_acl_fn(struct user_namespace *userns,
		    struct dentry *dent, struct posix_acl *acl,
		    int type) { return 0; }

		static const struct inode_operations
		    iops __attribute__ ((unused)) = {
			.set_acl = set_acl_fn,
		};
	],[])
	ZFS_LINUX_TEST_SRC([inode_operations_set_acl_userns], [
		#include <linux/fs.h>

		static int set_acl_fn(struct user_namespace *userns,
		    struct inode *inode, struct posix_acl *acl,
		    int type) { return 0; }

		static const struct inode_operations
		    iops __attribute__ ((unused)) = {
			.set_acl = set_acl_fn,
		};
	],[])
])

AC_DEFUN([ZFS_AC_KERNEL_INODE_OPERATIONS_SET_ACL], [
	AC_MSG_CHECKING([whether iops->set_acl() takes struct dentry])
	ZFS_LINUX_TEST_RESULT([inode_operations_set_acl_mntidmap_dentry], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_SET_ACL_DENTRY, 1,
		    [iops->set_acl() takes struct dentry])
	],[
		ZFS_LINUX_TEST_RESULT([inode_operations_set_acl_userns_dentry], [
			AC_MSG_RESULT(yes)
			AC_DEFINE(HAVE_SET_ACL_DENTRY, 1,
			    [iops->set_acl() takes struct dentry])
		],[
			AC_MSG_RESULT(no)
		])
	])
])

dnl #
dnl # Inode operations for NFSv4 ACLs.
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_INODE_OPERATIONS_NFS4_ACL], [
	ZFS_LINUX_TEST_SRC([inode_operations_nfs4_acl], [
		#include <linux/fs.h>
		#include <linux/nfs4_acl.h>

		static struct inode_operations iops __attribute__ ((unused));
		static int flag __attribute__ ((unused)) = SB_I_NFS4ACL;
	],[
		iops.get_nfs4_acl = NULL;
	])
])

AC_DEFUN([ZFS_AC_KERNEL_INODE_OPERATIONS_NFS4_ACL], [
	AC_MSG_CHECKING([whether iops->get_nfs4_acl() exists])
	ZFS_LINUX_TEST_RESULT([inode_operations_nfs4_acl], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_IOPS_NFS4_ACL, 1, [iops->get_nfs4_acl() exists])
	],[
		AC_MSG_RESULT(no)
	])
])

dnl #
dnl # The principal OWNER_RIGHTS@ in the kernel's NFSv4 ACLs.
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_NFS4_ACL_WHO_OWNER_RIGHTS], [
	ZFS_LINUX_TEST_SRC([nfs4_acl_who_owner_rights], [
		#include <linux/fs.h>
		#include <linux/nfs4_acl.h>
	],[
		int who __attribute__ ((unused)) = NFS4_ACL_WHO_OWNER_RIGHTS;
	])
])

AC_DEFUN([ZFS_AC_KERNEL_NFS4_ACL_WHO_OWNER_RIGHTS], [
	AC_MSG_CHECKING([whether NFS4_ACL_WHO_OWNER_RIGHTS exists])
	ZFS_LINUX_TEST_RESULT([nfs4_acl_who_owner_rights], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_NFS4_ACL_WHO_OWNER_RIGHTS, 1,
		    [NFS4_ACL_WHO_OWNER_RIGHTS exists])
	],[
		AC_MSG_RESULT(no)
	])
])

dnl #
dnl # The ACL type NFS4ACL_XDACL, which carries the principals RFC 8881
dnl # does not have, and the kernel's switch for the types that do not.
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_NFS4_ACL_XDACL], [
	ZFS_LINUX_TEST_SRC([nfs4_acl_xdacl], [
		#include <linux/fs.h>
		#include <linux/nfs4_acl.h>

		static int flag __attribute__ ((unused)) = SB_I_NFS4XDACL;
	],[
		bool hides __attribute__ ((unused)) =
		    nfs4_acl_type_hides_extended(NFS4ACL_XDACL);
	])
])

AC_DEFUN([ZFS_AC_KERNEL_NFS4_ACL_XDACL], [
	AC_MSG_CHECKING([whether NFS4ACL_XDACL exists])
	ZFS_LINUX_TEST_RESULT([nfs4_acl_xdacl], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_NFS4_ACL_XDACL, 1, [NFS4ACL_XDACL exists])
	],[
		AC_MSG_RESULT(no)
	])
])

dnl #
dnl # The ACL type NFS4ACL_XACL: the acl attribute with the principals RFC
dnl # 8881 does not have, for an NFSv4 client that said it knows them.
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_NFS4_ACL_XACL], [
	ZFS_LINUX_TEST_SRC([nfs4_acl_xacl], [
		#include <linux/nfs4_acl.h>
	],[
		enum nfs4_acl_type t __attribute__ ((unused)) = NFS4ACL_XACL;
	])
])

AC_DEFUN([ZFS_AC_KERNEL_NFS4_ACL_XACL], [
	AC_MSG_CHECKING([whether NFS4ACL_XACL exists])
	ZFS_LINUX_TEST_RESULT([nfs4_acl_xacl], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_NFS4_ACL_XACL, 1, [NFS4ACL_XACL exists])
	],[
		AC_MSG_RESULT(no)
	])
])

dnl #
dnl # draft-ietf-nfsv4-acls-update: the ACL_Choice operation, the dacl and
dnl # sacl for every filesystem that has them, and the superblock flag for
dnl # a filesystem that names no one without an id.
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_NFS4_ACL_CHOICE], [
	ZFS_LINUX_TEST_SRC([nfs4_acl_choice], [
		#include <linux/fs.h>
		#include <linux/nfs4_acl.h>

		static struct inode_operations iops __attribute__ ((unused));
		static int flag __attribute__ ((unused)) = SB_I_NFS4ACL_IDONLY;
		static struct nfs4_acl_choice c __attribute__ ((unused));
	],[
		iops.get_nfs4_acl_choice = NULL;
	])
])

AC_DEFUN([ZFS_AC_KERNEL_NFS4_ACL_CHOICE], [
	AC_MSG_CHECKING([whether iops->get_nfs4_acl_choice() exists])
	ZFS_LINUX_TEST_RESULT([nfs4_acl_choice], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_NFS4_ACL_CHOICE, 1,
		    [iops->get_nfs4_acl_choice() exists])
	],[
		AC_MSG_RESULT(no)
	])
])

dnl #
dnl # The principals CREATOR_OWNER@ and CREATOR_GROUP@.
dnl #
AC_DEFUN([ZFS_AC_KERNEL_SRC_NFS4_ACL_WHO_CREATOR], [
	ZFS_LINUX_TEST_SRC([nfs4_acl_who_creator], [
		#include <linux/fs.h>
		#include <linux/nfs4_acl.h>
	],[
		int who __attribute__ ((unused)) = NFS4_ACL_WHO_CREATOR_OWNER;
	])
])

AC_DEFUN([ZFS_AC_KERNEL_NFS4_ACL_WHO_CREATOR], [
	AC_MSG_CHECKING([whether NFS4_ACL_WHO_CREATOR_OWNER exists])
	ZFS_LINUX_TEST_RESULT([nfs4_acl_who_creator], [
		AC_MSG_RESULT(yes)
		AC_DEFINE(HAVE_NFS4_ACL_WHO_CREATOR, 1,
		    [NFS4_ACL_WHO_CREATOR_OWNER exists])
	],[
		AC_MSG_RESULT(no)
	])
])

AC_DEFUN([ZFS_AC_KERNEL_SRC_ACL], [
	ZFS_AC_KERNEL_SRC_POSIX_ACL_EQUIV_MODE_WANTS_UMODE_T
	ZFS_AC_KERNEL_SRC_POSIX_ACL_TO_XATTR_ALLOC
	ZFS_AC_KERNEL_SRC_INODE_OPERATIONS_GET_ACL
	ZFS_AC_KERNEL_SRC_INODE_OPERATIONS_SET_ACL
	ZFS_AC_KERNEL_SRC_INODE_OPERATIONS_NFS4_ACL
	ZFS_AC_KERNEL_SRC_NFS4_ACL_WHO_OWNER_RIGHTS
	ZFS_AC_KERNEL_SRC_NFS4_ACL_XDACL
	ZFS_AC_KERNEL_SRC_NFS4_ACL_XACL
	ZFS_AC_KERNEL_SRC_NFS4_ACL_CHOICE
	ZFS_AC_KERNEL_SRC_NFS4_ACL_WHO_CREATOR
])

AC_DEFUN([ZFS_AC_KERNEL_ACL], [
	ZFS_AC_KERNEL_POSIX_ACL_EQUIV_MODE_WANTS_UMODE_T
	ZFS_AC_KERNEL_POSIX_ACL_TO_XATTR_ALLOC
	ZFS_AC_KERNEL_INODE_OPERATIONS_GET_ACL
	ZFS_AC_KERNEL_INODE_OPERATIONS_SET_ACL
	ZFS_AC_KERNEL_INODE_OPERATIONS_NFS4_ACL
	ZFS_AC_KERNEL_NFS4_ACL_WHO_OWNER_RIGHTS
	ZFS_AC_KERNEL_NFS4_ACL_XDACL
	ZFS_AC_KERNEL_NFS4_ACL_XACL
	ZFS_AC_KERNEL_NFS4_ACL_CHOICE
	ZFS_AC_KERNEL_NFS4_ACL_WHO_CREATOR
])
