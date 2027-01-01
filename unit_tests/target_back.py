# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# check a target is rebuilt when its dep disappears, then comes back with the same content

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule

	lmake.manifest = ('Lmakefile.py','src')

	class Gen(Rule) :
		targets = { 'GEN' : ('gen','optional') }
		dep     = 'src'
		cmd     = 'mode=$(cat) ; [ $mode = absent ] || echo content >{GEN} ; [ $mode != err ]'

	class Cpy(Rule) :
		target = 'cpy'
		dep    = 'gen'
		cmd    = 'cat'

else :

	import ut

	for mode in ('ok','absent','ok','absent','err','ok') :
		print(mode,file=open('src','w'))
		ut.lmake( 'cpy' , rc=int(mode!='ok') , new=... , changed=... , done=... , steady=... , unlinked=... , failed=... )
		if mode=='ok' : assert open('cpy').read()=='content\n'
