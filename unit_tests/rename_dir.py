# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

if __name__!='__main__' :

	import os

	from lmake.rules import PyRule

	lmake.manifest = ('Lmakefile.py',)

	class Dut(PyRule) :
		autodep = '{Ad}'
		targets = {
			'DONE' : r'dut.{Ad:\w+}.done'
		,	'OUT'  : r'dut.{Ad    }.dir/{*:.*}'
		}
		def cmd() :
			tmp_dir = os.environ['TMPDIR']
			os.makedirs(OUT('tmp'))
			print('a',file=open(OUT('tmp/a'),'w'))
			print('b',file=open(OUT('tmp/b'),'w'))
			os.rename( OUT('tmp')        , f'{tmp_dir}/dir1' ) # files are moved together with their dir
			os.rename( f'{tmp_dir}/dir1' , f'{tmp_dir}/dir2' ) # .
			os.rename( f'{tmp_dir}/dir2' , OUT('tmp')        ) # .
			os.rename( OUT('tmp')        , OUT('out')        ) # .
			print('done',file=open(DONE,'w'))

	class Dut2(PyRule) :
		autodep = '{Ad}'
		target  = r'dut2.{Ad:.*}'
		def cmd() :
			tmp = os.environ['TMPDIR']
			os.mkdir(f'{tmp}/a')
			print('hello',file=open(f'{tmp}/a/f','w'))
			os.rename(f'{tmp}/a',f'{tmp}/b')               # both names are outside the repo
			print(open(f'{tmp}/b/f').read(),end='')

else :

	import ut

	# check that when a job renames a dir within the repo, the files it contains are recorded as targets under their new names
	# this must hold whatever the autodep method

	ads = lmake.autodeps

	ut.lmake( *(f'dut.{ad}.done'        for ad in ads              ) , done=len(ads) )
	ut.lmake( *(f'dut.{ad}.dir/out/{f}' for ad in ads for f in 'ab')                 ) # moved files are known as targets and are up-to-date
	ut.lmake( *(f'dut2.{ad}'            for ad in ads              ) , done=len(ads) )
