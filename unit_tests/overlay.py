# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

if __name__!='__main__' :

	import os

	from lmake.rules import Rule,PyRule

	lmake.manifest = (
		'Lmakefile.py'
	,	'read/dut'
	,	'read/dut4'
	,	'read/dut5'
	)

	class Dut(Rule) :
		views   = { 'read_write' : {'upper':'write','lower':'read'} }       # mount read_write as write on top of read
		targets = { 'DUT' : 'write/dut' }
		deps    = { 'SRC' : 'read/dut'  }
		cmd     = 'cd read_write ; cp dut $TMPDIR/dut ; cp $TMPDIR/dut dut' # a typical cmd that work in a dir rather than having inputs and outputs

	class Dut2(PyRule) :
		tmp_view = '/tmp'
		views    = { '/tmp/merged' : {'upper':'/tmp/upper','lower':'/usr/include','copy_up':'sys/'} } # create an overlay over a read-only dir
		target   = r'write/dut2{Sfx:(-\d+)?}'
		def cmd():
			import stat
			dir = '/tmp/merged/sys'                                                                   # a subdir that exists in /usr/include
			open(dir+'/testfile','w').write('good')
			print(open(dir+'/testfile').read())

	class Dut3(PyRule) :
		tmp_view = '/tmp'
		views    = { '/tmp/merged' : {'upper':'/tmp/upper','lower':'.'} }
		target   = 'dut3'
		def cmd() :
			print(open('/tmp/merged/read/dut').read(),end='')

	class Dut4(Rule) :
		views   = { 'read_write' : {'upper':'write','lower':'read'} }
		targets = { 'DUT' : 'write/dut4' }
		cmd     = 'cd read_write ; echo good >$TMPDIR/dut ; cp $TMPDIR/dut dut4'

	class Dut5(Rule) :
		views   = { 'read_write' : {'upper':'write','lower':'read'} }
		targets = { 'DUT' : 'write/dut5' }
		cmd     = 'cd read_write ; echo good >dut5'

	class Test(Rule) :
		target = r'{Test:[^-]*}{Sfx:(-\d+)?}.ok'
		deps   = { 'DUT' : '{Test}{Sfx}' }
		cmd    = '[ $(cat {DUT}) = good ] || cat {DUT} >&2'

else :

	import os

	import ut

	open('test_overlay','w')
	if os.system('setfattr -n user.test -v 1 test_overlay')!=0 :
		print('cannot overlay',file=open('skipped','w'))         # overlays need xattr to work
		exit()

	os.makedirs('read' ,exist_ok=True)
	os.makedirs('write',exist_ok=True)

	print('good',file=open('read/dut' ,'w'))
	print('bad' ,file=open('read/dut4','w'))
	print('bad' ,file=open('read/dut5','w'))

	n = 4
	ut.lmake( *(f'write/dut2-{i}' for i in range(n)) , done=n )

	ut.lmake( 'write/dut.ok' , 'write/dut2.ok' , 'dut3.ok' , 'write/dut4.ok' , 'write/dut5.ok' , new=3 , done=10 )
