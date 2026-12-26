# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

if __name__!='__main__' :

	import os.path as osp

	from lmake.rules import Rule,PyRule

	lmake.manifest = ('Lmakefile.py',)

	lmake.config.link_support = 'full_ext' # links from outside repo to within repo are only supported in this mode

	repo = lmake.repo_root
	top  = osp.dirname(repo)
	dirs = {
		'rel' : f'{top}/lnk_rel/gen'                        # lnk_rel -> repo
	,	'abs' : f'{top}/lnk_abs/{repo.split("/",2)[2]}/gen' # lnk_abs -> /<first component of repo>
	}

	class Gen(Rule) :
		target  = r'gen/{File:.*}'
		autodep = 'ld_preload'
		cmd     = 'echo {File}'

	class Dut(PyRule) :
		target  = r'{Lnk:rel|abs}.{Ad:\w+}'
		autodep = '{Ad}'
		def cmd() :
			try                      : print(open(f'{dirs[Lnk]}/{Lnk}.{Ad}').read())
			except FileNotFoundError : print('missing')

else :

	import os

	import ut

	# check a failing access to a file of the repo is recorded as a dep when repo is reached through a symbolic link lying above it,
	# whether link target is relative (lnk_rel) or is the absolute path of a dir above repo (lnk_abs) :
	# gen/<lnk>.<autodep> does not exist when <lnk>.<autodep> first runs, so it must then be built and <lnk>.<autodep> must be rerun

	n_ads = len(lmake.autodeps)

	os.makedirs( 'repo/LMAKE' , exist_ok=True )
	os.symlink( 'repo'                        , 'lnk_rel' )
	os.symlink( '/'+os.getcwd().split('/')[1] , 'lnk_abs' )          # a dir above repo, short enough for the target to be stored in the inode wherever this test is run
	open('repo/Lmakefile.py','w').write(open('Lmakefile.py').read())
	os.chdir('repo')

	ut.lmake( *(f'{lnk}.{ad}' for lnk in ('rel','abs') for ad in lmake.autodeps) , may_rerun=2*n_ads , done=4*n_ads )
