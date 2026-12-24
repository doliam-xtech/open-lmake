# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

docker_from = 'centos:7'

compulsory = (
	'devtoolset-11'
,	'git'
,	'groff'
,	'm4'
,	'python3 python3-devel'
,	'wget'
)

optional = (
	'pcre2 pcre2-devel'
,
#,	'glibc-devel.i686 libgcc.i686 gcc-toolset-11-libstdc++-devel.i686'
#,	'slurm slurm-slurmd slurm-libpmi slurm-munge slurm-devel' # does not work
)

qemu = (
	'kernel'
,	'tini'
)

# not necessary for lmake
ancillary = (
	'man'
,
	# necessary to compile slurm 23.11
#,	'mariadb-client mariadb-shared mariadb-devel mariadb-server mariadb-backup'
#,	'munge-devel'
#,	'pam-devel'
#,	"'perl(ExtUtils::MakeMaker)'"
#,	'readline-devel'
#,	'rpm-build'
#,	'sudo'
)

cmds = (
	'''
		sed -i -e 's!^mirrorlist=!#mirrorlist=!' -e 's!^#\\? *baseurl=http://mirror!baseurl=http://vault!' /etc/yum.repos.d/CentOS-Base.repo          \\
	&&	sed -i -e 's!^mirrorlist=!#mirrorlist=!' -e 's!^#\\? *baseurl=http://mirror!baseurl=http://vault!' /etc/yum.repos.d/CentOS-fasttrack.repo     \\
	&&	sed -i -e 's!^mirrorlist=!#mirrorlist=!' -e 's!^#\\? *baseurl=http://mirror!baseurl=http://vault!' /etc/yum.repos.d/CentOS-x86_64-kernel.repo \\
	&&	sed -i -e 's!^mirrorlist=!#mirrorlist=!' -e 's!^#\\? *baseurl=http://mirror!baseurl=http://vault!' /etc/yum.repos.d/CentOS-CR.repo            \\
	&&	yum install -y centos-release-scl                                                                                                             \\
	&&	sed -i -e 's!^mirrorlist=!#mirrorlist=!' -e 's!^#\\? *baseurl=http://mirror!baseurl=http://vault!' /etc/yum.repos.d/CentOS-SCLo-scl-rh.repo   \\
	&&	sed -i -e 's!^mirrorlist=!#mirrorlist=!' -e 's!^#\\? *baseurl=http://mirror!baseurl=http://vault!' /etc/yum.repos.d/CentOS-SCLo-scl.repo      \\
	&&	yum install -y epel-release
	'''
,	f"yum install -y {' '.join(compulsory)}"
,	f"yum install -y {' '.join(optional  )}"
,	f"yum install -y {' '.join(qemu      )}"
,	f"yum install -y {' '.join(ancillary )}"
,	'yum clean all'
	# regenerate initramfs as docker image does not contain the adequate drivers to boot qemu
,	'''
		kver=$(ls /lib/modules | sort -V | tail -n 1) \\
	&&	dracut                                        \\
			--force                                                  \\
			--no-hostonly                                            \\
			--kver $kver                                             \\
			--add-drivers "virtio_blk virtio_pci virtio_ring virtio" \\
			/boot/initramfs-$kver.img
	'''
)

extra_path = '/opt/rh/devtoolset-11/root/usr/bin'
