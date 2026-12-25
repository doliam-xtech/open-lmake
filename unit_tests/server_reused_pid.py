# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# check that a server marker left by a crashed server is ignored if its pid has been reused by another process

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule

	lmake.manifest = ('Lmakefile.py',)

	class Dut(Rule) :
		target = r'dut{N:\d}'
		cmd    = 'echo {N}'

else :

	import subprocess as sp

	from socket import getfqdn

	import ut

	ut.lmake( 'dut0' , done=1 ) # ensure repo is initialized

	sleep = sp.Popen(('sleep','100'))
	try :
		print(f'{getfqdn()}:1/1\n{sleep.pid}',file=open('LMAKE/server','w')) # as if left by a server that has crashed
		ut.lmake( 'dut1' , done=1 )
		assert sleep.poll() is None
	finally :
		sleep.kill()
		sleep.wait()
