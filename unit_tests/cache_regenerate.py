# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# a star target is no longer generated when its job is remade

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	,	'src2'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class Cached(Rule) :
		virtual = True
		cache   = 'my_cache'

	class Flip(Cached) :             # x.flipd/a is generated or not based on something lmake is not aware of
		target  = r'{File:\w+}.flip'
		targets = { 'STAR' : r'{File:\w+}.flipd/{*:\w+}' }
		dep     = 'src'
		cmd     = 'mkdir -p {File}.flipd ; [ -e ../no_flip ] || cat src >{File}.flipd/a ; cat src'

	class FlipRead(Rule) :
		target = r'{File:\w+}.flipr'
		deps   = { 'DEP':'{File}.flipd/a' , 'SRC2':'src2' }
		cmd    = 'cat {DEP} {SRC2}'

else :

	import os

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
		print('src' ,file=open('src' ,'w'))
		print('src2',file=open('src2','w'))

	repo('A')
	ut.lmake( 'x.flip' , done=1 , new=1 )

	# cache entry is replaced by one that does not generate x.flipd/a, while it is only needed when we know FlipRead must run
	repo('flip')
	ut.lmake( 'x.flipr' , hit_done=... , hit_steady=... , done=1 , new=2 )
	os.unlink('x.flipd/a')
	open('../no_flip','w')
	repo('flip2')
	ut.lmake( '--cache-method=upload' , 'x.flip' , done=1 , new=1 )
	os.chdir('../flip')
	print('new2',file=open('src2','w'))
	ut.lmake( 'x.flipr' , rc=1 , changed=1 , hit_done=... , hit_steady=... , unlinked=... ) # server used to loop forever
