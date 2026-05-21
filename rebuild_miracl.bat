@echo off
setlocal

set "GCC=C:\Users\50216\Downloads\x86_64-13.2.0-release-win32-seh-ucrt-rt_v11-rev0 (1)\mingw64\bin\gcc.exe"
set "AR=C:\Users\50216\Downloads\x86_64-13.2.0-release-win32-seh-ucrt-rt_v11-rev0 (1)\mingw64\bin\ar.exe"

set "ROOT=C:\Users\50216\Desktop\miracl-app"
set "INC=%ROOT%\miracl\include"
set "SRC=%ROOT%\miracl\source"
set "LIB=%ROOT%\miracl\lib\miracl.a"

cd /d "%SRC%"

del /q *.o 2>nul
del /q "%LIB%" 2>nul

"%GCC%" -I"%INC%" -c ^
mrcore.c ^
mrarth0.c ^
mrarth1.c ^
mrarth2.c ^
mralloc.c ^
mrsmall.c ^
mrio1.c ^
mrio2.c ^
mrgcd.c ^
mrxgcd.c ^
mrjack.c ^
mrbits.c ^
mrrand.c ^
mrprime.c ^
mrbuild.c ^
mrflash.c ^
mrmonty.c ^
mrpower.c ^
mrcurve.c

if errorlevel 1 goto :fail

"%AR%" rcs "%LIB%" ^
mrcore.o ^
mrarth0.o ^
mrarth1.o ^
mrarth2.o ^
mralloc.o ^
mrsmall.o ^
mrio1.o ^
mrio2.o ^
mrgcd.o ^
mrxgcd.o ^
mrjack.o ^
mrbits.o ^
mrrand.o ^
mrprime.o ^
mrbuild.o ^
mrflash.o ^
mrmonty.o ^
mrpower.o ^
mrcurve.o

if errorlevel 1 goto :fail

echo.
echo MIRACL rebuilt successfully.
"%AR%" -t "%LIB%"
goto :end

:fail
echo.
echo Build failed.
pause
exit /b 1

:end
pause
endlocal