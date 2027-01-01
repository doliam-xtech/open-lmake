# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# lcheck_deps only asks for the deps of the job on disk, not for the deps of these deps

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	)

	class Read(Rule) :
		target = r'{File:.*}.rd'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP}'

	class Chk(Rule) :
		target = r'{File:.*}.chk'
		cmd    = '( cat {File} 2>/dev/null || : ) ; lcheck_deps ; cat {File}'

else :

	import os
	import os.path as osp

	import ut

	top = os.getcwd()

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		print('src',file=open('src','w'))

	def chk( present=() , absent=() ) :
		for f in present : assert     osp.lexists(f),f'{f} does not exist'
		for f in absent  : assert not osp.lexists(f),f'{f} exists'

	def content(f) : return open(f).read()

	# queries must be answered correctly without cache
	repo('chk_no_cache')
	ut.lmake( 'src.rd.rd'     , done=2 , new=1 )
	os.unlink('src.rd')
	ut.lmake( 'src.rd.rd.chk' , done=1 )
	chk( ('src.rd.rd.chk',) , ('src.rd',) ) # src.rd.rd is up-to-date, src.rd is not needed
	print('src new',file=open('src','w'))
	ut.lmake( '-n' , 'src.rd.rd.chk' , changed=1 , dep=3 , ETE=... )
	assert content('src.rd.rd')=='src\n'

	repo('chk_no_cache2')
	ut.lmake( 'src.rd.rd' , done=2 , new=1 )
	print('src new',file=open('src','w'))
	ut.lmake( 'src.rd.rd.chk' , changed=1 , done=3 , rerun=1 ) # src.rd.rd is out-of-date when queried
	assert content('src.rd.rd.chk')==2*'src new\n'
	ut.lmake( 'src.rd.rd.chk' )
