# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# version.o is linked into both toto and tata, the cache holds version.o and toto but not tata
# the version.o entry disappears from the cache after its status has been downloaded (for toto) and before its content is needed (to link tata)
# - if version.c embeds a build stamp : version.o cannot be regenerated identically, build must converge
# - else                              : everything is ok in a single command

import ut

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule,PyRule

	from step import stamp

	lmake.manifest = (
		'Lmakefile.py'
	,	'step.py'
	,	'ut.py'
	,	'version.c'
	,	'toto.c'
	,	'tata.c'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class Compile(Rule) :
		target = r'{File:\w+}.o'
		dep    = '{File}.c'
		cache  = 'my_cache'
		if stamp : cmd = 'gcc -DSTAMP=\\"$(date +%s%N)\\" -c -o {File}.o {File}.c'
		else     : cmd = 'gcc -DSTAMP=\\"none\\"           -c -o {File}.o {File}.c'

	class Slow(PyRule) : # let test script evict version.o
		target = 'slow'
		dep    = 'ut.py'
		def cmd() :
			ut.trigger_sync(0)
			ut.wait_sync   (1)

	class Toto(Rule) :
		target = 'toto'
		deps   = { 'MAIN':'toto.o' , 'VERSION':'version.o' }
		cache  = 'my_cache'
		cmd    = 'gcc -o toto toto.o version.o'

	class Tata(Rule) :
		target = 'tata'
		deps   = { 'MAIN':'tata.o' , 'VERSION':'version.o' , 'SLOW':'slow' } # wait for slow before asking for version.o content
		cache  = 'my_cache'
		cmd    = 'gcc -o tata tata.o version.o'

else :

	import os
	import os.path    as osp
	import subprocess as sp

	top = os.getcwd()

	def mk_repo(name,stamp) :
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		ut.mk_syncs(2)
		print(f'stamp={stamp}'                          ,file=open('step.py'  ,'w'))
		print('const char* version() { return STAMP ; }',file=open('version.c','w'))
		for exe in ('toto','tata') :
			print(f'#include <stdio.h>\nconst char* version() ;\nint main() {{ printf("{exe} %s\\n",version()) ; }}',file=open(f'{exe}.c','w'))

	def stamp_of(exe) :
		res = sp.check_output(('./'+exe,),universal_newlines=True).split()
		assert res[0]==exe
		return res[1]

	def report(title) :
		print(title,':',*(f'{e}={stamp_of(e)}' for e in ('toto','tata')),'version.o',osp.exists('version.o'))

	for stamp in (False,True) :
		os.chdir(top)
		if osp.exists('CACHE') : os.rename('CACHE','bck')
		os.makedirs('CACHE/LMAKE')
		print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))
		#
		mk_repo(f'A{stamp}',stamp)
		ut.lmake( 'toto' , 'tata.o' , done=4 , new=... )
		cached = stamp_of('toto')
		#
		mk_repo(f'B{stamp}',stamp)
		cmd = ut.lmake( 'toto' , 'tata' , wait=False )
		ut.wait_sync(0)                                                                    # slow is running, toto and version.o have hit
		assert os.system('chmod -R u+w ../CACHE/version.o ; rm -rf ../CACHE/version.o')==0
		ut.trigger_sync(1)
		cmd( hit_done=... , hit_steady=... , done=... , steady=... , bad_cache_download=... , new=... )
		report(f'stamp={stamp} : cache={cached} after 1st lmake')
		if not stamp : ut.lmake( 'toto' , 'tata' )
		else         : ut.lmake( 'toto' , 'tata' , done=... , hit_done=... , hit_steady=... , steady=... )
		report(f'stamp={stamp} : cache={cached} after 2nd lmake')
		assert stamp_of('toto')==stamp_of('tata')                                          # build has converged
		ut.lmake( 'toto' , 'tata' )                                                        # and is stable
