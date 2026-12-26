# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

if __name__!='__main__' :

	import os.path as osp

	from lmake.rules import Rule,PyRule

	lmake.manifest = ('Lmakefile.py',)

	class Gen(Rule) :
		target  = r'gen/{File:.*}'
		autodep = 'ld_preload'
		cmd     = 'echo {File}'

	class Back(PyRule) :
		target  = r'back.{Ad:\w+}'
		autodep = '{Ad}'
		def cmd() :
			try                      : print(open(f'../repo/gen/{Ad}').read()) # goes out of repo and comes back : this is gen/{Ad}
			except FileNotFoundError : print('missing')

	class Out(PyRule) :
		target  = r'out.{Ad:\w+}'
		autodep = '{Ad}'
		def cmd() :
			print(osp.exists(f'../ext.{Ad}'))                                  # stays out of repo

else :

	import os

	import ut

	# check failing accesses through a relative path that climbs above repo root :
	# - if path comes back into repo, the file is a dep as if it were accessed directly : it must be built and job must be rerun
	# - if path stays out of repo, the file is external and is not a dep                : nothing must be said when it appears

	n_ads = len(lmake.autodeps)
	backs = [ f'back.{ad}' for ad in lmake.autodeps ]
	outs  = [ f'out.{ad}'  for ad in lmake.autodeps ]

	os.makedirs('repo/LMAKE',exist_ok=True)
	open('repo/Lmakefile.py','w').write(open('Lmakefile.py').read())
	os.chdir('repo')

	ut.lmake( *backs , may_rerun=n_ads , done=2*n_ads )

	ut.lmake( *outs , done=n_ads )
	for ad in lmake.autodeps : print('ext',file=open(f'../ext.{ad}','w'))
	ut.lmake( *outs )
