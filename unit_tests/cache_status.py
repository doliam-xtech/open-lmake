# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# upon cache hit, targets are only downloaded if their content is needed, else only their status is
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

	class Star(Cached) :
		target  = r'{File:\w+}.star'
		targets = { 'OUT' : r'{File:\w+}.dir/{*:\w+}' }
		dep     = 'src'
		cmd     = 'mkdir -p {File}.dir ; cat src >{File}.dir/a ; echo b >{File}.dir/b ; >{File}.dir/empty ; ln -s a {File}.dir/lnk ; echo star'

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

	class Hidden(Cached) :
		target = r'{File:.*}.hid'
		cmd    = 'cat {File}'

	class Read(Rule) :
		target = r'{File:.*}.rd'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP}'

	class HiddenRead(Rule) :
		target = r'{File:.*}.hrd'
		cmd    = 'cat {File}'

	class HiddenReadMark(Rule) :   # mark is only asked once File has been analyzed
		target = r'{File:.*}.hrdm'
		cmd    = 'cat {File} mark'

	class Bad(Cached) :
		target = r'{File:.*}.bad'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; exit 1'

else :

	import os
	import os.path    as osp
	import subprocess as sp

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

	def chk( present=() , absent=() ) :
		for f in present : assert     osp.lexists(f),f'{f} does not exist'
		for f in absent  : assert not osp.lexists(f),f'{f} exists'

	def content(f) : return open(f).read()

	repo('A')
	ut.lmake( 'x.o.exe.exe' , 'x.ma.exe' , 'x.star.exe' , 'x.slowo.exe' , 'x.o.hid' , 'x.dir/a.exe' , 'x.dir/lnk.hid' , 'mark' , done=... , may_rerun=... , rerun=... , new=... )

	repo('chain')
	ut.lmake( 'x.o.exe.exe' , hit_done=... , hit_steady=... , new=1 )
	chk( ('x.o.exe.exe',) , ('x.o','x.o.exe') )
	ut.lmake( 'x.o.exe.exe' )                                        # nothing to do
	ut.lmake( 'x.o' , hit_done=... , hit_steady=... )                # content is now asked
	assert content('x.o')=='src\n'
	ut.lmake( 'x.o.exe.exe' , 'x.o' )
	ut.lmake( '-a' , 'x.o.exe.exe' , hit_done=... , hit_steady=... ) # -a asks for all intermediate files
	chk(('x.o','x.o.exe','x.o.exe.exe'))
	assert content('x.o.exe.exe')=='src\nexe\nexe\n'

	repo('archive')
	ut.lmake( '-a' , 'x.o.exe.exe' , hit_done=... , hit_steady=... , new=1 )
	chk(('x.o','x.o.exe','x.o.exe.exe'))

	# x.o is read by a job that has to run
	repo('reader')
	ut.lmake( 'x.o.exe' , 'x.o.rd' , hit_done=... , hit_steady=... , done=1 , new=1 ) # x.o is hit twice : status then content
	assert content('x.o.exe')=='src\nexe\n'
	assert content('x.o.rd')=='src\n'

	# idem but in a later command
	repo('reader2')
	ut.lmake( 'x.o.exe' , hit_done=... , hit_steady=... , new=1 )
	ut.lmake( 'x.o.rd' , hit_done=... , hit_steady=... , done=1 )
	assert content('x.o.rd')=='src\n'
	ut.lmake( 'x.o.rd' , 'x.o.exe' )

	# final target is not in cache, although its job may hit
	repo('miss')
	ut.lmake( 'x.o.exe.exe.exe' , hit_done=... , hit_steady=... , done=1 , new=1 )
	assert content('x.o.exe.exe.exe')=='src\nexe\nexe\nexe\n'
	ut.lmake( 'x.o.exe.exe.exe' )

	# jobs in error are not cached
	repo('error')
	ut.lmake( 'x.o.exe.bad' , hit_done=... , hit_steady=... , failed=1 , new=1 , rc=1 )
	ut.lmake( 'x.o.exe.bad' , failed=... , rc=1 )

	# hidden deps are only known from cache
	repo('hidden')
	ut.lmake( 'x.o.hid' , hit_done=... , hit_steady=... , new=1 )
	chk( ('x.o.hid',) , ('x.o',) )
	ut.lmake( 'x.o.hid' )
	ut.lmake( 'x.o.hrd' , rerun=... , may_rerun=... , hit_done=... , hit_steady=... , done=1 ) # autodep discovers x.o, which is missing on disk
	assert content('x.o.hrd')=='src\n'
	ut.lmake( 'x.o.hrd' , 'x.o.hid' )

	repo('hidden_lnk')
	ut.lmake( 'x.dir/lnk.hid' , hit_done=... , hit_steady=... , new=1 )
	assert content('x.dir/lnk.hid')=='src\n'
	ut.lmake( 'x.dir/lnk.hid' )

	# content of x.slowo is asked while x.slowo is waiting for x.slow
	repo('waiting')
	ut.lmake( 'x.slowo.exe' , 'x.slowo.hrdm' , done=3 , may_rerun=... , rerun=... , hit_done=... , hit_steady=... , new=... )
	assert content('x.slowo.exe' )=='slow\nexe\n'
	assert content('x.slowo.hrdm')=='slow\n'
	ut.lmake( 'x.slowo.exe' , 'x.slowo.hrdm' )

	# content of x.mb is asked while only status of x.ma is needed
	repo('multi')
	ut.lmake( 'x.ma.exe' , hit_done=... , hit_steady=... , new=1 )
	ut.lmake( 'x.mb' , 'x.ma.exe' , hit_done=... , hit_steady=... )
	chk(('x.mb','x.ma.exe'))

	repo('multi2')
	ut.lmake( 'x.ma.exe' , 'x.mb.rd' , hit_done=... , hit_steady=... , done=1 , new=1 )
	chk(('x.ma.exe','x.mb.rd'))
	ut.lmake( 'x.ma.exe' , 'x.mb.rd' )

	repo('star')
	ut.lmake( 'x.dir/a.exe' , hit_done=... , hit_steady=... , new=1 )
	chk( ('x.dir/a.exe',) , ('x.star','x.dir/a','x.dir/b','x.dir/empty','x.dir/lnk') )
	ut.lmake( 'x.dir/a.exe' , 'x.dir/b.rd' , hit_done=... , hit_steady=... , done=1 )
	assert content('x.dir/b.rd')=='b\n'
	ut.lmake( 'x.dir/a.exe' , 'x.dir/b.rd' , 'x.star' , 'x.dir/a' , 'x.dir/b' , 'x.dir/empty' , 'x.dir/lnk' , hit_done=... , hit_steady=... )
	assert content('x.star'     )=='star\n'
	assert content('x.dir/empty')==''
	assert content('x.dir/lnk'  )=='src\n'

	# ldebug refuses job if its deps have not been downloaded
	repo('ldebug')
	ut.lmake( 'x.o.exe' , hit_done=... , hit_steady=... , new=1 )
	p = sp.run( ('ldebug','-n','x.o.exe') , stdout=sp.PIPE , universal_newlines=True )
	assert p.returncode==1 and 'dep not on disk : x.o' in p.stdout and 'consider : lmake -a x.o.exe' in p.stdout , p
	ut.lmake( '-a' , 'x.o.exe' , hit_done=... , hit_steady=... )
	assert os.system('ldebug -n x.o.exe')==0
