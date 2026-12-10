# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# check files are quarantined even if they cannot be renamed
# this occurs with beegfs (EBUSY) if their writer was killed while closing them, here we use another file system (EXDEV)

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule

	lmake.manifest = ('Lmakefile.py',)

	class Dut(Rule) :
		target = r'dut{N:\d}'
		cmd    = 'echo good'

else :

	import os
	import tempfile

	import ut

	ut.lmake( 'dut1' , 'dut2' , done=2 )

	with tempfile.TemporaryDirectory(dir='/dev/shm') as d :

		os.symlink(d,'LMAKE/quarantine')

		with open('dut1','w') as f : f.write('manual')
		os.unlink (            'dut2')
		os.symlink('nowhere' , 'dut2')
		for f in ('dut1','dut2') : os.utime( f , (1_000_000_000,1_000_000_000) , follow_symlinks=False )

		ut.lmake( 'dut1' , 'dut2' , quarantined=2 , steady=2 )

		for f in ('dut1','dut2') :
			assert open(f).read()=='good\n'
			assert os.lstat('LMAKE/quarantine/'+f).st_mtime_ns//1_000_000_000==1_000_000_000 , f
		assert open       ('LMAKE/quarantine/dut1').read()=='manual'
		assert os.readlink('LMAKE/quarantine/dut2')       =='nowhere'
