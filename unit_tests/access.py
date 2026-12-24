# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

ads = [ ad for ad in lmake.autodeps if ad.startswith('ld_') ] # ptrace and seccomp have never recorded access, they are not checked here

if __name__!='__main__' :

	import os

	from lmake.rules import Rule,PyRule

	lmake.manifest = ('Lmakefile.py',)

	class Opt(Rule) :
		target = r'{File:.*}.opt'
		cmd    = ''

	class Sh(Rule) :
		targets = { 'DUT' : r'dut.sh.{Ad:\w+}' }
		autodep = '{Ad}'
		cmd     = 'if [ -r {DUT}.opt ] ; then echo yes ; else echo no ; fi >{DUT}'         # bash calls faccessat

	class Py(PyRule) :
		targets = { 'DUT' : r'dut.py.{Ad:\w+}' }
		autodep = '{Ad}'
		def cmd() :
			print( 'yes' if os.access(DUT+'.opt',os.R_OK) else 'no' , file=open(DUT,'w') ) # python calls access

else :

	# check testing a file with access or faccessat (with no X_OK) makes it a dep
	# the tested file does not exist but is buildable : it must be built and the job rerun, which then finds it

	import ut

	tgts = [ f'dut.{interp}.{ad}' for interp in ('sh','py') for ad in ads ]

	ut.lmake( *tgts , may_rerun=len(tgts) , done=2*len(tgts) )

	for t in tgts : assert open(t).read()=='yes\n',t
