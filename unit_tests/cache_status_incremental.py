# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# upon cache hit, targets are only downloaded if their content is needed, else only their status is
# this file tests incremental targets
# - repo A fills the cache
# - then each scenario runs in its own fresh repo, sharing the same cache

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule

	from step import cmd_sfx

	lmake.manifest = (
		'Lmakefile.py'
	,	'step.py'
	,	'src'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class Cached(Rule) :
		virtual = True
		cache   = 'my_cache'

	class Inc(Cached) :
		targets = { 'INC' : ( r'{File:\w+}.inc' , 'incremental' ) }
		dep     = 'src'
		cmd     = 'cat src >{INC}'

	class IncStar(Cached) :
		target  = r'{File:\w+}.incs'
		targets = { 'INC' : ( r'{File:\w+}.incd/{*:\w+}' , 'incremental' ) }
		dep     = 'src'
		cmd     = 'mkdir -p {File}.incd ; cat src >{File}.incd/$(cat src) ; cat src'

	class SideInc(Cached) :
		target       = r'{File:\w+}.sinc'
		side_targets = { 'SIDE' : ( r'{File:\w+}.log' , 'incremental' ) }
		dep          = 'src'
		cmd          = 'cat src >>{SIDE} ; cat src'

	class Maybe(Cached) :           # incremental targets are left untouched if src contains keep
		target  = r'{File:\w+}.may'
		targets = {
			'INC'  : ( r'{File:\w+}.mayi'         , 'incremental' , 'optional' )
		,	'STAR' : ( r'{File:\w+}.mayd/{*:\w+}' , 'incremental'              )
		}
		side_targets = { 'SIDE' : ( r'{File:\w+}.mayl' , 'incremental' ) }
		dep          = 'src'
		cmd          = '''
			if ! grep -q keep src ; then
				mkdir -p {File}.mayd
				for f in {INC} {File}.mayd/a {SIDE} ; do cat src >>$f ; done
			fi
			cat src
		''' + cmd_sfx

	class Must(Cached) :            # idem, but it is an error if INC does not exist after execution
		target  = r'{File:\w+}.mus'
		targets = { 'INC' : ( r'{File:\w+}.musi' , 'incremental' ) }
		dep     = 'src'
		cmd     = 'grep -q keep src || cat src >>{INC} ; cat src'

	class Epoch(Rule) :               # an empty file dated at the epoch looks like a file that has never been downloaded
		target  = r'{File:\w+}.epoch'
		targets = { 'STAR' : ( r'{File:\w+}.epochd/{*:\w+}' , 'incremental' ) }
		dep     = 'src'
		cmd     = 'mkdir -p {File}.epochd ; [ -e {File}.epochd/a ] || touch -d @0 {File}.epochd/a ; cat src'

	class Exe(Cached) :
		target = r'{File:.*}.exe'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; echo exe'

	class Read(Rule) :
		target = r'{File:.*}.rd'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP}'

else :

	import os
	import os.path as osp

	import ut

	os.makedirs('CACHE/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))
	top = os.getcwd()

	def set_cmd(sfx) :
		print(f'cmd_sfx={sfx!r}',file=open('step.py','w'))

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		set_cmd('')
		print('src',file=open('src','w'))

	def chk(*files) :
		for f in files : assert osp.lexists(f),f'{f} does not exist'

	def content(f) : return open(f).read()

	inc_exes = ('x.inc.exe','x.incs.exe','x.sinc.exe')

	repo('A')
	print('old',file=open('src','w')) ; ut.lmake( 'x.inc' , 'x.incs' , 'x.sinc' , new=1     , done=3  )
	print('src',file=open('src','w')) ; ut.lmake( *inc_exes                      , changed=1 , done=6  ) # incremental jobs run incrementally
	ut.lmake( 'x.may.exe' , 'x.mus.exe' , 'y.may.exe' , 'y.mus.exe' , done=8 )

	repo('inc')
	ut.lmake( *inc_exes , hit_done=... , hit_steady=... , new=1 )
	chk(*inc_exes)
	ut.lmake( 'x.inc.rd' , 'x.sinc' , hit_done=... , hit_steady=... , done=1 )
	assert content('x.inc.rd')=='src\n'
	assert content('x.sinc'  )=='src\n'

	repo('inc_archive')
	ut.lmake( '-a' , *inc_exes , hit_done=... , hit_steady=... , new=1 )
	chk(*inc_exes,'x.inc','x.incs','x.sinc')

	# an old version must not be taken for the new one
	repo('inc_old')
	print('old',file=open('src','w'))
	ut.lmake( 'x.inc' , 'x.incs' , 'x.sinc' , hit_done=... , hit_steady=... , new=1 )
	print('src',file=open('src','w'))
	ut.lmake( *inc_exes , changed=1 , hit_done=... , hit_steady=... )
	ut.lmake( 'x.inc' , 'x.sinc' , hit_done=... , hit_steady=... )
	assert content('x.inc' )=='src\n'
	assert content('x.sinc')=='src\n'
	ut.lmake( 'x.incd/old.exe' , 'x.incd/src.exe' , hit_done=... , hit_steady=... , done=... , dep_error=... , failed=... , rc=1 ) # x.incd/old does not exist any more
	assert content('x.incd/src.exe')=='src\nexe\n'

	# job ran incrementally, it is refused with -I, even if only status is needed
	repo('no_inc')
	ut.lmake( '-I' , 'x.inc.exe' , bad_cache_download=1 , done=1 , hit_done=... , hit_steady=... , new=1 )
	assert content('x.inc.exe')=='src\nexe\n'
	# idem after a status only hit
	repo('no_inc2')
	ut.lmake(        'x.inc.exe' , hit_done=... , hit_steady=... , new=1 )
	ut.lmake( '-I' , 'x.inc.exe' , bad_cache_download=... , steady=1 )
	assert content('x.inc.exe')=='src\nexe\n'

	# job runs after a hit and does not write its incremental targets, they must not be believed to exist if they are not on disk
	for cause in ('evicted','none','no_inc','err') :
		repo('maybe_'+cause)
		x     = 'y' if cause=='evicted' else 'x'
		seeds = (x+'.mayi',x+'.mayd/a')
		asked = (*seeds,*(f+'.rd' for f in seeds),x+'.musi.rd')
		opts  = {'evicted':(),'no_inc':('-I',)}.get(cause,('--cache-method=none',))
		ut.lmake( x+'.may.exe' , x+'.mus.exe' , hit_done=... , hit_steady=... , new=1 )
		print(f'keep_{cause}',file=open('src','w'))                                                    # not in cache
		if cause=='evicted' : assert os.system('chmod -R u+w ../CACHE/y.m* ; rm -rf ../CACHE/y.m*')==0
		if cause=='err'     : set_cmd('exit 1')
		if cause=='err'     : ut.lmake( *opts , x+'.may.exe' , rc=1 , changed=1 , failed=1 )
		else                : ut.lmake( *opts , x+'.may.exe' ,        changed=1 , done=2   )
		must = osp.exists(x+'.musi') and cause!='no_inc'
		ut.lmake( *opts , x+'.mus.exe' , rc=int(not must) , done=... , steady=... , failed=... )       # static targets must exist
		for src in (f'keep_{cause}',f'keep2_{cause}') :
			print(src,file=open('src','w'))
			for f in (*asked,x+'.musi') :
				ok = osp.exists(f.replace('.rd','')) and not ( cause=='err' and '.may' in f )
				ut.lmake( f , rc=int(not ok) , changed=... , steady=... , done=... , failed=... , dep_error=... , hit_done=... , hit_steady=... )
		set_cmd('')
		print('new',file=open('src','w'))
		ut.lmake( *asked , changed=1 , done=... , hit_done=... , hit_steady=... )
		for f in asked : assert content(f).endswith('new\n')

	repo('epoch')
	ut.lmake( 'x.epochd/a.rd' , done=2 , new=1 )
	print('epoch',file=open('src','w'))
	ut.lmake( 'x.epochd/a.rd' , changed=1 , done=1 ) # x.epochd/a is untouched
	chk('x.epochd/a','x.epochd/a.rd')
