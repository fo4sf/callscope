# The game behind "Try it"

The website's demo uses answers saved from the real CallScope, run on a small game written for this page.

`game.cpp` is the game. `V2` is its update and `NAMES` keeps the function names.

To build it on Windows, open a Visual Studio x64 command prompt in this folder and run:

```
cl /nologo /c /O2 /GS- /Gy /W3 /DNAMES /DX /Fogame.obj game.cpp
link /nologo /DLL /NOENTRY /NODEFAULTLIB /OPT:NOICF /OPT:REF /Brepro /OUT:game.dll game.obj
cl /nologo /c /O2 /GS- /Gy /W3 /DNAMES /DV2 /Fogame-update.obj game.cpp
link /nologo /DLL /NOENTRY /NODEFAULTLIB /OPT:NOICF /OPT:REF /Brepro /OUT:game-update.dll game-update.obj
cl /nologo /c /O2 /GS- /Gy /W3 /DX /Fogame-nonames.obj game.cpp
link /nologo /DLL /NOENTRY /NODEFAULTLIB /OPT:NOICF /OPT:NOREF /Brepro /OUT:game-nonames.dll game-nonames.obj
```

The answers in `docs/game.js` come from CallScope v0.1.10: `funcs`, `callers`, `callees`, `xrefs`, `path`, `hook` and `reloc`. Assembly and C come from `dump` on the main branch, because v0.1.10 doesn't have it. `game-nonames.dll` gives the answers for hidden names.

This is our own code, so its assembly and C can be shown. Never put output from a commercial game here. Built files don't belong in the repository either.
