# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

if __name__!='__main__' :

	from lmake.rules import Rule,PyRule

	lmake.manifest = ('Lmakefile.py',)

	class Gen(Rule) :
		target  = r'phy_dir/{File:\w+}.h'
		autodep = 'ld_preload'
		cmd     = 'echo {File}'

	class Dut(PyRule) :
		target  = r'dut.{Ad:.*}'
		views   = { 'log_dir/' : 'phy_dir/' }
		autodep = '{Ad}'
		def cmd() :
			try                      : print(open(f'log_dir/{Ad}.h').read(),end='') # relative path from repo root, file does not exist at first run
			except FileNotFoundError : print('absent')

else :

	import os

	import ut

	# check a failed open of a relative path under a dir view is recorded as a dep on the physical file, not on the path as seen through the view
	# as this dep is buildable, it must be built and job must be rerun

	os.makedirs('phy_dir',exist_ok=True)

	n = len(lmake.autodeps)
	ut.lmake( *( f'dut.{ad}' for ad in lmake.autodeps) , may_rerun=n , done=n*2 )
	for ad in lmake.autodeps : assert open(f'dut.{ad}').read()==f'{ad}\n',f'bad content for {ad}'
