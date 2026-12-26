# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

started = 'LMAKE/lmake/started'
go      = 'LMAKE/lmake/go'

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	)

	lmake.config.backends.local.cpu = 1 # a single job runs at a time, others wait in the backend

	class Dut(Rule) :
		target = r'dut{Digit:\d}'
		dep    = 'src'
		cmd    = f'''
			>{started}                                # tell test script a job is running
			while [ ! -e {go} ] ; do sleep 0.1 ; done # wait for test script
			cat
		'''

else :

	import os
	import os.path    as osp
	import subprocess as sp
	import time

	import ut

	# check frozen files can be listed while a job is running and others are waiting in the backend : build must go on
	# as a control, the same build is first done without listing frozen files

	def build( src , list_frozen , **kwds ) :
		for f in (started,go) :
			try                      : os.unlink(f)
			except FileNotFoundError : pass
		print(src,file=open('src','w'))
		proc = ut.lmake( 'dut1' , 'dut2' , 'dut3' , wait=False , done=3 , **kwds )
		try :
			while not osp.exists(started) :                                       # when a job is running, the 2 others are waiting in the backend
				assert proc.proc.poll() is None,'lmake exited before any job ran'
				time.sleep(0.1)
			if list_frozen : sp.run(('lmark','-f','-l'),check=True)
		finally :
			open(go,'w')                                                          # let jobs go
		proc()

	build( 1 , False , new    =1 )
	sp.run(('lmark','-f','-a','frozen'),check=True) # ensure there is a frozen file to list
	build( 2 , False , changed=1 )
	build( 3 , True  , changed=1 )
