# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# upon cache hit, targets are only downloaded if their content is needed, else only their status is
# this file tests the consistency of the disk with what is recorded
# - repo A fills the cache
# - then each scenario runs in its own fresh repo, sharing the same cache

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class Cached(Rule) :
		virtual = True
		cache   = 'my_cache'

	class Obj(Cached) :
		target = r'{File:\w+}.o'
		dep    = 'src'
		cmd    = 'cat src'

	class Strip(Cached) :
		target = r'{File:\w+}.strip'
		dep    = 'src'
		cmd    = 'grep -v "#"'

	class Star(Cached) :
		target  = r'{File:\w+}.star'
		targets = { 'OUT' : r'{File:\w+}.dir/{*:\w+}' }
		dep     = 'src'
		cmd     = 'mkdir -p {File}.dir ; cat src >{File}.dir/a ; echo b >{File}.dir/b ; >{File}.dir/empty ; ln -s a {File}.dir/lnk ; echo star'

	class Exe(Cached) :
		target = r'{File:.*}.exe'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; echo exe'

	class Deep(Cached) :
		target = r'deep/dir/{File:\w+}.do'
		dep    = 'src'
		cmd    = 'cat src'

	class Flat(Cached) :
		target = r'flat_{File:\w+}'
		dep    = 'deep/dir/{File}.do'
		cmd    = 'cat'

else :

	import os
	import os.path as osp

	import ut

	os.makedirs('CACHE/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))
	top = os.getcwd()

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		print('src',file=open('src','w'))

	def chk(*files) :
		for f in files : assert osp.lexists(f),f'{f} does not exist'

	def content(f) : return open(f).read()

	repo('A')
	ut.lmake( 'x.o.exe.exe' , 'x.dir/a.exe' , 'flat_x' , done=7 , new=1 )
	print('src\n#comment',file=open('src','w')) ; ut.lmake( 'x.strip.exe' , changed=1 , done=2 )
	print('src'          ,file=open('src','w')) ; ut.lmake( 'x.strip.exe' , changed=1 , done=... , steady=... )

	# target dir may exist or not
	repo('deep')
	print('old',file=open('src','w')) ; ut.lmake( 'flat_x' ,             done=2     , new=1 )
	print('src',file=open('src','w')) ; ut.lmake( 'flat_x' , changed=1 , hit_done=... , hit_steady=... )
	assert content('flat_x')=='src\n'
	ut.lmake( 'deep/dir/x.do' , hit_done=... , hit_steady=... )
	assert content('deep/dir/x.do')=='src\n'
	repo('deep2')
	ut.lmake( 'flat_x' , hit_done=... , hit_steady=... , new=1 )
	assert content('flat_x')=='src\n'
	ut.lmake( 'deep/dir/x.do' , hit_done=... , hit_steady=... )
	assert content('deep/dir/x.do')=='src\n'

	# jobs whose targets have never been downloaded can be repaired
	repo('repair')
	p = ut.lmake( 'x.o.exe.exe' , hit_done=... , hit_steady=... , new=1 , wait=False )
	p(fast_exit=False)                                                                 # repo cannot be repaired while server is running
	assert os.system('lmake_repair')==0
	ut.lmake( 'x.o.exe.exe' , new=1 )
	assert content('x.o.exe.exe')=='src\nexe\nexe\n'
	ut.lmake( 'x.o' , hit_done=... , hit_steady=... )
	assert content('x.o')=='src\n'

	# an old version must not be taken for the new one
	repo('old')
	print('old',file=open('src','w'))
	ut.lmake( 'x.o' , 'x.star' , done=2 , new=1 )
	assert content('x.o')=='old\n'
	print('src',file=open('src','w'))
	ut.lmake( 'x.o.exe' , 'x.dir/a.exe' , changed=1 , hit_done=... , hit_steady=... )
	assert content('x.o.exe'    )=='src\nexe\n'
	assert content('x.dir/a.exe')=='src\nexe\n'
	ut.lmake( 'x.o' , 'x.star' , 'x.dir/a' , 'x.dir/b' , hit_done=... , hit_steady=... )
	assert content('x.o'    )=='src\n'
	assert content('x.star' )=='star\n'
	assert content('x.dir/a')=='src\n'
	assert content('x.dir/b')=='b\n'
	assert not osp.exists('LMAKE/quarantine')

	# target is already up-to-date on disk
	repo('same')
	ut.lmake( 'x.strip' , hit_done=... , hit_steady=... , new=1 )
	print('src\n#comment',file=open('src','w'))
	ut.lmake( 'x.strip.exe' , changed=1 , hit_done=... , hit_steady=... )
	ut.lmake( 'x.strip' , 'x.strip.exe' , hit_done=... , hit_steady=... )
	assert content('x.strip')=='src\n'
	print('src',file=open('src','w'))
	print('by hand',file=open('x.strip','w'))                                             # unless it has been modified
	ut.lmake( 'x.strip.exe' , changed=1 , quarantined=1 , hit_done=... , hit_steady=... )
	ut.lmake( 'x.strip' , hit_done=... , hit_steady=... )
	assert content('x.strip')=='src\n'

	# hand-written versions must not be taken for the generated ones, but must not be lost
	repo('by_hand')
	os.makedirs('x.dir')
	for f in ('x.o','x.dir/a') : print('by hand',file=open(f,'w'))
	ut.lmake( 'x.o.exe' , 'x.dir/a.exe' , quarantined=2 , hit_done=... , hit_steady=... , new=1 )
	chk('x.o.exe','x.dir/a.exe')
	assert content('LMAKE/quarantine/x.o'    )=='by hand\n'
	assert content('LMAKE/quarantine/x.dir/a')=='by hand\n'
	print('by hand2',file=open('x.o','w'))                  # after status has been downloaded
	ut.lmake( 'x.o.exe' )
	ut.lmake( 'x.o' , quarantined=1 , hit_done=... , hit_steady=... )
	assert content('x.o'                 )=='src\n'
	assert content('LMAKE/quarantine/x.o')=='by hand2\n'
