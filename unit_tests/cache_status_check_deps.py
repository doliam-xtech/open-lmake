# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# upon cache hit, targets are only downloaded if their content is needed, else only their status is
# this file tests lcheck_deps, that asks for content while job is running
# - repo A fills the cache
# - then each scenario runs in its own fresh repo, sharing the same cache

import ut

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule,PyRule

	lmake.manifest = (
		'Lmakefile.py'
	,	'ut.py'
	,	'src'
	,	'src2'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class Cached(Rule) :
		virtual = True
		cache   = 'my_cache'

	class Obj(Cached) :
		target = r'{File:\w+}.o'
		dep    = 'src'
		cmd    = 'cat src'

	class Multi(Cached) :
		targets = { 'A':r'{File:\w+}.ma' , 'B':r'{File:\w+}.mb' }
		dep     = 'src'
		cmd     = 'cat src >{A} ; echo b >{B}'

	class Slow(PyRule) :            # wait for Mark
		target = r'{File:\w+}.slow'
		deps   = { 'SRC2':'src2' , 'UT':'ut.py' }
		def cmd() :
			ut.wait_sync(0)
			print('slow')

	class Mark(PyRule) :
		target = 'mark'
		dep    = 'ut.py'
		def cmd() : ut.trigger_sync(0)

	class SlowObj(Cached) :
		target = r'{File:\w+}.slowo'
		deps   = { 'SLOW' : '{File}.slow' }
		cmd    = 'cat {SLOW}'

	class Exe(Cached) :
		target = r'{File:.*}.exe'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; echo exe'

	class Chk(Rule) :
		target = r'{File:.*}.chk'
		cmd    = '( cat {File} 2>/dev/null || : ) ; lcheck_deps ; cat {File}'

	class ChkMark(Rule) :          # mark is only asked once File has been analyzed
		target = r'{File:.*}.chkm'
		cmd    = '( cat {File} mark 2>/dev/null || : ) ; lcheck_deps ; cat {File}'

else :

	import os

	os.makedirs('CACHE/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))
	top = os.getcwd()

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		ut.mk_syncs(1)
		print('src' ,file=open('src' ,'w'))
		print('src2',file=open('src2','w'))

	def content(f) : return open(f).read()

	repo('A')
	ut.lmake( 'x.o.exe.exe' , 'x.ma.exe' , 'x.slowo.exe' , 'mark' , done=9 , new=... )

	# content of x.o is queried after its job has hit
	repo('chk_done')
	ut.lmake( 'x.o.exe' , 'x.o.chk' , hit_done=... , hit_steady=... , done=1 , may_rerun=... , rerun=... , new=1 )
	assert content('x.o.chk')=='src\nsrc\n'
	ut.lmake( 'x.o.exe' , 'x.o.chk' )

	# idem but through another target
	repo('chk_fresh')
	ut.lmake( 'x.ma.exe' , 'x.mb.chk' , hit_done=... , hit_steady=... , done=1 , may_rerun=... , rerun=... , new=1 )
	assert content('x.mb.chk')=='b\nb\n'
	ut.lmake( 'x.ma.exe' , 'x.mb.chk' )

	# idem but while job is waiting for its deps
	repo('chk_wait')
	ut.lmake( 'x.slowo.exe' , 'x.slowo.chkm' , hit_done=... , hit_steady=... , done=3 , may_rerun=... , rerun=... , new=... )
	assert content('x.slowo.chkm')=='slow\nslow\n'
	ut.lmake( 'x.slowo.exe' , 'x.slowo.chkm' )

	# deps of x.o.exe.exe are only needed once it is out-of-date
	repo('chk_up_to_date')
	ut.lmake( 'x.o.exe.exe'     , hit_done=... , hit_steady=... , new=1 )
	ut.lmake( 'x.o.exe.exe.chk' , done=1 )
	assert content('x.o.exe.exe.chk')==2*'src\nexe\nexe\n'
	print('src\n#comment',file=open('src','w'))                                    # x.o.exe.exe is out-of-date
	ut.lmake( 'x.o.exe.exe.chk' , changed=1 , done=4 , may_rerun=... , rerun=... )
	assert content('x.o.exe.exe.chk')==2*'src\n#comment\nexe\nexe\n'
