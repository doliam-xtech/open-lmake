# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import os
import pwd
import sys
import textwrap

uid  = os.geteuid()
user = pwd.getpwuid(uid).pw_name

extra_path = ''
exec( open(sys.argv[1]).read() )
if extra_path : path_pfx = extra_path+':'
else          : path_pfx = ''

if True            : cmd = textwrap.dedent(cmd)[1:]
if cmd[-1:]=='\n'  : cmd =                 cmd[:-1]
if True            : cmd = textwrap.indent(cmd,'\t\t')
if cmd[:2]=='\t\t' : cmd =                 cmd[2:]

sys.stdout.write(textwrap.dedent(f'''
	FROM {docker_from}

	RUN \\
		{cmd}

	RUN \\
			useradd -m --uid {uid} --home-dir /home/{user} {user} && chmod a+rx /home/{user} \\
		&&	echo '{user} ALL = NOPASSWD: ALL' >> /etc/sudoers

	USER    {uid}:{uid}
	WORKDIR /home/{user}
	CMD     bash
	ENV     USER={user}
	ENV     HOME=/home/{user}
''')[1:])
if extra_path :
	sys.stdout.write(textwrap.dedent(f'''
		ENV     PATH={path_pfx}$PATH
	''')[1:])
