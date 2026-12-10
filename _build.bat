@echo off
cd /d "%~dp0"
set "CM=C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
"%CM%" --build build --config Release > buildlog.txt 2>&1
echo DONE=%ERRORLEVEL%> builddone.txt
