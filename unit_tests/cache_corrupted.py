# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# when the content of a cache entry is corrupted, this must be reported and job must run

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

	class Raw(Cached) :
		target  = r'{File:\w+}.raw'
		targets = {
			'INC'  : ( r'{File:\w+}.rawi'         , 'incremental' )
		,	'STAR' : ( r'{File:\w+}.rawd/{*:\w+}' , 'incremental' )
		}
		side_targets = { 'SIDE' : ( r'{File:\w+}.rawl' , 'incremental' ) }
		dep          = 'src'
		cmd          = '''
			mkdir -p {File}.rawd
			for f in {INC} {File}.rawd/a {SIDE} ; do cat src >>$f ; done
			cat src
		'''

	class Link(Cached) :
		targets = { 'LNK' : r'{File:\w+}.lnk' }
		dep     = 'src'
		cmd     = 'cat >/dev/null ; ln -s src {LNK}'

	class Zlib(Cached) :
		target      = r'{File:\w+}.zlib'
		dep         = 'src'
		compression = ('zlib',1)
		cmd         = 'for i in $(seq 1000) ; do echo $i ; done ; cat src'

	class Zstd(Zlib) :
		target      = r'{File:\w+}.zstd'
		compression = 1

	class Exe(Cached) :
		target = r'{File:.*}.exe'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; echo exe'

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
		print('src',file=open('src','w'))

	def content(f) : return open(f).read()

	files = [ f'{how}.{ext}' for how in ('empty','trunc','garbage') for ext in ('raw','lnk','zlib','zstd') ]

	def corrupt(f) :
		assert os.system(f'chmod -R u+w {top}/CACHE/{f}')==0
		for d in os.scandir(f'{top}/CACHE/{f}') :
			for e in os.scandir(d) :
				if not e.name.endswith('-data') : continue
				sz = e.stat().st_size
				if   f.startswith('empty') : os.truncate(e.path,0      )
				elif f.startswith('trunc') : os.truncate(e.path,sz*2//3)
				else :
					hdr_sz = 0 if f.endswith(('.raw','.lnk')) else 16 # keep header if compressed, so that corruption is seen while uncompressing
					with open(e.path,'r+b') as fd :
						fd.seek(hdr_sz)
						fd.write(bytes(i*37%251 for i in range(sz-hdr_sz)))

	repo('A')
	ut.lmake( *(f+'.exe' for f in files) , done=2*len(files) , new=1 )

	for f in files :
		repo(f)
		corrupt(f)
		ut.lmake( f , bad_cache_download=1 , done=1 , new=1 )
		ut.lmake( f                                         )

	# if content is not downloaded upon first hit, it is needed later
	for f in files :
		repo(f+'.later')
		ut.lmake( f+'.exe' , bad_cache_download=... , done=... , hit_done=... , hit_steady=... , new=1 )
		corrupt(f)
		ut.lmake( f , bad_cache_download=... , steady=... )
		ut.lmake( f                                         )

	# idem with incremental targets, which are needed to run job
	for f in files :
		if f.endswith('.lnk') : continue # link is always the same
		repo(f+'.run')
		ut.lmake( f+'.exe' , bad_cache_download=... , done=... , hit_done=... , hit_steady=... , new=1 )
		corrupt(f)
		print('corrupted',file=open('src','w'))
		ut.lmake( f+'.exe' , changed=1 , done=2 )
		assert content(f).endswith('corrupted\n')
