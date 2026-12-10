# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

docker_from = 'ubuntu:20.04'

compulsory = (
	'git'
,	'groff m4'
,	'python3-dev'
,	'wget'
)

optional = (
#,	'libpcre2-dev'
#,	'libslurm-dev'
	'python2'
,	'python3-numba python3-venv'
)

# not necessary for lmake
ancillary = (
	'gdb'
,)

cmd = f'''
		apt-get update --fix-missing                                                 \\
	&&	DEBIAN_FRONTEND=noninteractive apt-get install -y software-properties-common \\
	&&	apt-get install -y build-essential                                           \\
	&&	apt-get install -y                                                           \\
			{' '.join(compulsory)} \\
			{' '.join(optional  )} \\
			{' '.join(ancillary )} \\
	&&	add-apt-repository ppa:ubuntu-toolchain-r/test    \\
	&&	apt-get update                                    \\
	&&	apt-get install -y --no-install-recommends g++-11 \\
	&&	apt-get clean
'''
