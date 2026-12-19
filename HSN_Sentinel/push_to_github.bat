@echo off
cd /d "%~dp0"
where git >nul 2>&1 || (echo Install Git from git-scm.com first. & pause & exit /b 1)
echo Create an EMPTY repository on github.com (no README), then paste its link.
set /p REPO=Repository URL: 
if not exist .git git init || goto :fail
git add . || goto :fail
git commit -m "Sentinel AI: integrated release" || echo Nothing new to commit, or set git user.name and user.email first.
git branch -M main
git remote remove origin >nul 2>&1
git remote add origin "%REPO%" || goto :fail
git push -u origin main || goto :fail
echo Done.
pause
exit /b 0
:fail
echo Upload failed. Read the message above.
pause
exit /b 1
