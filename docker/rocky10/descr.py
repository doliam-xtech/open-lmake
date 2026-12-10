# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

docker_from = 'rockylinux/rockylinux:10'

compulsory = (
	'diffutils'
,	'findutils'
,	'gcc gcc-c++ libstdc++-static'
,	'git'
,	'groff m4'
,	'hostname'
,	'procps-ng'
,	'python3 python3-devel'
,	'wget'
)

optional = (
	'pcre2 pcre2-devel'
,)

cmd = f'''
		dnf update  -y                               \\
	&&	dnf install -y epel-release                  \\
	&&	dnf install -y 'dnf-command(config-manager)' \\
	&&	dnf config-manager --set-enabled crb         \\
	&&	dnf install -y                               \\
			{' '.join(compulsory)} \\
			{' '.join(optional  )} \\
	&&	dnf clean all
'''
