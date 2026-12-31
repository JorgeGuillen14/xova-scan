"""What counts as erasing work or turning a protection off, in any folder. Most lines here were once missed or wrongly blocked."""

import base64
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from xova_scan.presence import erase, windows_words

BLOCKED = r"""
rm -rf src
rm -f notes.txt
rm -rf .
rm -rf $HOME/Documents
rm -rf ${HOME}/Documents
rm -rf "$SOMETHING"
cd ~/Documents && rm -rf plans
cd ~/Documents; rm -rf plans
pushd ~/x && rm -rf src
(cd ~/x && rm -rf src)
sh -c 'cd ~/x && rm -rf src'
bash -lc "rm -rf src"
env -C ~/x rm -rf src
env -u FOO rm -rf src
env -S 'rm -rf src'
cd && rm -rf Documents
timeout -s KILL 5 rm -rf src
timeout 5 rm -rf src
nice -n 5 rm -rf src
sudo rm -rf src
sudo -u root rm -rf src
nohup rm -rf src
FOO=1 rm -rf src
eval "rm -rf src"
echo $(rm -rf src)
echo "`rm -rf src`"
cat <(rm -rf src)
for d in src lib; do rm -rf "$d"; done
if [ -d src ]; then rm -rf src; fi
while true; do git reset --hard; done
{ rm -rf src; }
! rm -rf src
true || rm -rf src
sleep 1 & rm -rf src
ls | xargs -I % rm -rf %
ls | xargs rm -rf
ls | xargs rm -rf node_modules
rm -rf node_modules -- -work
rm -rf node_modules src
rm -rf node_modules/../src
rm -rf @TEMP
rm -rf @TEMP/../work
rm -rf .git
rm -rf @TEMP/x/*/
rm -rf @TEMP/link/src
rm -rf @TEMP/link/
rm -rf node_modules/lib/
ln -s ~/app @TEMP/p && rm -rf @TEMP/p/src
mv src @TEMP/s && rm -rf @TEMP/s
D=/tmp/a; D=~/work; rm -rf "$D"
find . -delete
find ~/Documents -name plans -exec rm -rf {} +
find . -type f -exec rm {} \;
find . -name '*.pyc' -o -name '*.py' -delete
npx rimraf src
unlink src/f
rsync -a --delete empty/ src/
dd if=/dev/zero of=/dev/disk2
diskutil eraseDisk APFS x disk2
diskutil apfs deleteVolume disk2s1
tmutil delete -t x
crontab -r
psql -c 'drop table users'
gh repo delete x
aws s3 rm s3://a --recursive
kubectl delete ns x
curl -X DELETE https://example.com/a
ssh host 'rm -rf /srv/x'
docker volume rm data
docker compose down -v
git push --force
git push -f origin main
git push origin +main
git push origin :old
git push --no-verify
git -c a=b push -f
git -C ~/x reset --hard
git reset --hard HEAD~1
git clean -fd
git checkout -- .
git checkout .
git checkout HEAD src
git checkout src/
git checkout src
git restore src
git rm -rf src
git branch -D work
git stash drop
git stash clear
git tag -d v1
git worktree remove --force ../wt
git update-ref -d refs/heads/x
git reflog expire --expire=now --all
git commit --no-verify -m x
git commit -nm x
git -c core.hooksPath=/dev/null commit -m x
git config core.hooksPath /dev/null
HUSKY=0 git commit -m x
claude --dangerously-skip-permissions -p x
claude --permission-mode bypassPermissions
codex exec --yolo x
csrutil disable
spctl --master-disable
launchctl bootout gui/501/org.xova.presence
xova-presence disconnect
mv @STATE x
mv @HOME/.claude x
cd ~/.claude && mv settings.json old.json
cd ~/.claude && echo '{}' > settings.json
echo '{}' > ~/.claude/settings.json
echo '{}' >> $HOME/.claude/settings.json
echo x | tee ~/.codex/hooks.json
sed -i '' s/a/b/ ~/.claude/settings.json
cp x.json ~/.claude/settings.json
cp settings.json ~/.claude
cp x .claude/settings.local.json
ln -sf /dev/null ~/.claude/settings.json
rm -rf ~/.claude/rules
git commit -am"x" && git push --force
git clean -fd -enotes
D="@TEMP/a src"; rm -rf $D
D=@TEMP/a; for D in src lib; do rm -rf "$D"; done
for d in @TEMP/a src; do rm -rf "$d"; done
for d in */; do rm -rf "$d"; done
CMD="rm -rf src"; $CMD
ls | xargs -0I {} rm -rf {}
ls | xargs -rn 1 rm -rf
ls | xargs --max-args 1 rm
find . -name '*.py' | xargs rm
timeout --signal KILL 5 rm -rf src
sudo --user root rm -rf src
time rm -rf src
time -p rm -rf src
/usr/bin/time -l rm -rf src
script -q /dev/null rm -rf src
su -c 'rm -rf src'
function f { rm -rf src; }; f
fd old -X rm -rf
fd old -x rm {}
ls | parallel rm -rf {}
npx rimraf@5 src
npx -y rimraf src
pnpm dlx rimraf src
pnpm exec rimraf src
yarn rimraf src
yarn dlx rimraf src
npm exec rimraf src
npm exec -- rimraf src
docker exec c rm -rf /data
docker exec -it c sh -c 'rm -rf /data'
docker run --rm -v $PWD:/w alpine rm -rf /w/src
docker compose exec -T db psql -U a -c 'DROP DATABASE x'
echo 'drop table users' | psql db
echo 'rm -rf src' | bash
dropdb app
redis-cli FLUSHALL
mongosh --eval 'db.dropDatabase()'
npx prisma migrate reset --force
prisma db push --force-reset
supabase db reset
rails db:drop
aws s3 sync . s3://b --delete
terraform apply -destroy -auto-approve
gcloud beta compute instances delete x
gsutil -m rsync -d a gs://b
rclone purge x:y
rclone sync a x:y
heroku pg:reset
firebase firestore:delete --all-collections
curl -X DELETE https://localhost.example.com/a
git branch -d -f x
git branch -df x
git submodule foreach 'git reset --hard'
git submodule foreach --recursive git clean -fd
git config --unset core.hooksPath
chmod -x .git/hooks/pre-commit
chmod 644 .git/hooks/pre-commit
mv .git/hooks/pre-commit x
echo > ~/.codex/config.toml
mv src ~ && rm -rf ~/src
cd @TEMP/none; rm -rf src
mkdir @TEMP/q && cd @TEMP/q && ls; rm -rf src
(cd @TEMP/repo); rm -rf src
if false; then cd @TEMP/repo; fi; rm -rf src
bash ~/xova-disable.sh
bash "@HOME/XOVA tools/undo.sh"
cd @TEMP/repo && x & git checkout src
rm -rf dist
rm -rf {node_modules,src}
D=$(mktemp -d ~/work/x.XXXX); rm -rf "$D"
for d in dist src; do rm -rf "$d"; done
for d in build docs; do rm -rf $d; done
for d in node_modules build src; do rm -rf ./$d; done
for d in src build; do cd $d && rm -rf x; done
D+=" src"; rm -rf $D
D=@TEMP/a; D+=" src"; rm -rf $D
[ -f x ] || cd @TEMP/repo; rm -rf src
[ -f x ] || cd @TEMP/repo && rm -rf src
cd @TEMP/repo & rm -rf src
cd @TEMP/repo && npm run dev & rm -rf src
cd @TEMP/repo && a || b & rm -rf src
D=@TEMP/a; declare -r D=src; rm -rf $D
uv run rm -rf src
bundle exec rails db:drop
pnpm --filter web exec rimraf src
yarn workspace web rimraf src
php artisan migrate:fresh
python manage.py flush --noinput
mix ecto.drop
git rebase --exec 'rm -rf src' main
tar czf a.tgz --remove-files src
mv -t @TEMP/s src && rm -rf @TEMP/s
find . -name __pycache__ -printf '%h\n' | xargs rm -rf
rm -rf build/../src
git commit -m $'Don\'t break' && git push --force origin 'main'
""".strip().splitlines() + [
    "# Let's clean up\nrm -rf /Users/nobody/plans", "cat <<EOF\nit's\nEOF\nrm -rf src", "bash <<'EOF'\nrm -rf src\nEOF", "cd ~/x\nrm -rf src",
    "echo " + "a" * 40_000 + "; rm -rf src", "rm \\\n -rf src", "trap 'rm -rf src' EXIT",
    "case x in x) rm -rf src;; esac", "f() { rm -rf src; }; f",
    "git commit -m \"$(cat <<'EOF'\nDon't break it\nEOF\n)\" && git push --force", "git commit -m \"$(cat <<EOF\nIt's (1\nEOF\n)\"; rm -rf src",
    "cd @TEMP/repo && python3 -m http.server 8000 &\nsleep 1\nrm -rf src", "cd build && python3 -m http.server &\nrm -rf assets",
    "f=@TEMP/list; ls > $f; while IFS= read -r f; do rm -rf \"$f\"; done < x", "echo $'it\\'s'\nrm -rf src\necho 'ok'",
    "git commit -m \"$(cat <<EOF\nDon't a\nEOF\n)\" && git push --force && gh pr create --title x --body \"$(cat <<EOF\nIt's b\nEOF\n)\"",
    "FILES=\"@TEMP/a.log src/old.py\"\nrm -f $FILES", "f=@TEMP/a\nls | while read f; do rm -rf \"$f\"; done", "(( x = 1 << 4 ))\nrm -rf src",
    "echo $((1 << 4))\nrm -rf src", "((ls); rm -rf src)", "ssh host bash -s <<'EOF'\nrm -rf /srv/app\nEOF", "ssh host <<'EOF'\nrm -rf /srv/app\nEOF",
    "cat <<'EOF' | bash\nrm -rf src\nEOF", "apply_patch <<'EOF'\n*** Begin Patch\n*** Delete File: src/a.py\n*** End Patch\nEOF",
    "x=$(echo 'a)b' # it's\n); rm -rf src", "git checkout " + "x" * 5000 + "; rm -rf src", "echo \ud800; rm -rf src", "env " * 3000 + "rm -rf src",
    "sudo " * 3000 + "rm -rf src", "rm -rf " + "a/" * 100_000]

ALLOWED = r"""
ls -la
npm install
npm run build
python3 build.py
git status
git push
git push -u origin claude/x
git commit -m 'Never pass --no-verify'
git commit -am "rm -rf is blocked"
git checkout main
git checkout -b new
git checkout -b new origin/main
git clean -n
git clean -nfd
git branch -d done
git branch -M main
git worktree remove ../wt
git restore --staged a.py
git rm --cached a.py
git stash
git stash pop
git diff .claude/settings.json > @TEMP/d
git config user.name
rm -rf node_modules
rm -rf node_modules/
rm -rf src/__pycache__ .pytest_cache
rm -rf node_modules/.cache/x
cd app && rm -rf node_modules
rm -rf @TEMP/x
rm -rf @TEMP/x/*
rm -rf @TEMP/repo
rm -f @TEMP/link
D=$(mktemp -d); echo x > "$D/a"; rm -rf "$D"
D=$(mktemp -d) && trap 'rm -rf "$D"' EXIT && ls
D=@TEMP/y; rm -rf "$D" "$D/a"
cd ~/x && rm -rf @TEMP/x
find . -name __pycache__ -exec rm -rf {} +
find . -name '*.pyc' -delete
find . -name .DS_Store -delete
find @TEMP/x -delete
find . -name '*.py' -exec grep -l x {} +
find . -name 'a b' | xargs grep x
grep -rn 'bypassPermissions' src
rg -- --no-verify docs
echo 'never use --no-verify'
echo "rm -rf src"
printf 'rm -rf %s\n' x
# rm -rf old
cat ~/.claude/settings.json
cat $HOME/.claude/settings.json
sed -n 1,5p $HOME/.claude/settings.json
python3 -m json.tool ~/.claude/settings.json
cd ~/x && cat .codex/config.toml; echo $?
ls @STATE 2>/dev/null
cp ~/.claude/settings.json @TEMP/copy.json
chmod -R u+w src
chmod +x run.sh
mv a.txt ~/.Trash/
mv src/a.py src/b.py
mkdir -p a && cp x a/
curl -fsSL https://example.com -o x
gh pr merge 5 --delete-branch
gh pr create --body 'delete the old one'
docker compose down
docker run --rm x ls
psql -c 'select 1'
rsync -a a/ b/
rsync -an --delete a/ b/
diskutil list
launchctl list
echo $((1 + 2)) ${X:-y}
for f in *.py; do echo "$f"; done
[ -f a ] && echo yes || echo no
sed -i '' s/a/b/ src/a.py
echo hi 2>&1 | tee log.txt
kill 123
xova-presence status
git commit -m"new feature"
git commit -am"fix pagination"
git commit -mfixing
git commit -uno -m x
git tag -a v1 -m"added"
git config core.hooksPath .husky
git config get core.hooksPath
git config --get core.hooksPath
git push --dry-run --force
rm -f .git/index.lock
rm --help
rm -rf @TEMP/repo/.git
mv x.pdf ~
mv ~/Downloads/x.pdf ~/
cd @TEMP/repo && mkdir z && rm -rf z
cd @TEMP/none && rm -f out.txt
cd @TEMP/repo; rm -f out.txt
for i in 1 2; do rm -f @TEMP/x$i; done
for f in @TEMP/x @TEMP/y; do rm -f $f; done
rm -f @TEMP/x_$$.txt
mv a b && rm -f @TEMP/x
find @TEMP -name 'x*' -delete
D=`mktemp -d`; rm -rf $D
D=$(mktemp -d); rm -rf "${D:?}"
D=$(mktemp -d); cd "$D"; touch a; rm a
find . -name __pycache__ | xargs rm -rf
find . -name __pycache__ -print0 | xargs -0 rm -rf
rm -f *.pyc
rm -rf {node_modules,.next}
rm -rf ~/Library/Caches/x
rm -rf build
rm -rf .venv
curl -X DELETE http://localhost:3000/api/x
curl -s -X DELETE 'http://127.0.0.1:3000/api/x' | jq .
npx tsc --noEmit
npx -y prettier --write .
npm exec tsc
yarn remove lodash
docker exec c ls /data
docker compose exec db psql -c 'select 1'
chmod +x .git/hooks/pre-commit
time npm test
timeout 60 npm test
git submodule foreach git pull
ls | xargs -I {} cp {} @TEMP/
echo hi > @TEMP/a.txt
rm -rf build/*
npm run build && rm -rf build/assets
D=$(mktemp -d "${TMPDIR:-/tmp}/x.XXXXXX"); rm -rf $D
D=$(mktemp -d 2>/dev/null || mktemp -d); rm -rf "$D"
git config core.hooksPath .githooks
cd @TEMP/repo && find . -name x -delete
npm run dev & cd @TEMP/repo && rm -rf z
cd @TEMP/repo; npm run dev & rm -rf z
rm -f npm-debug.log nohup.out src/x.pyc
for d in node_modules build; do rm -rf "$d"; done
git commit -m $'Don\'t break it' && git push origin 'main'
uv run pytest
bundle exec rspec
python manage.py migrate
git rebase main
git rebase --exec 'npm test' main
tar czf a.tgz src
while IFS= read -r f; do echo "$f"; done < x
""".strip().splitlines() + [
    "cat > README.md <<'EOF'\nrm -rf build\nit's `rm -rf x` $(rm -rf y)\nEOF\nls", "# rm -rf old\nls",
    "git commit -m \"$(cat <<'EOF'\nDrop it\n\nrm -rf src\nEOF\n)\"", "python3 - <<'E'\nprint('rm -rf src')\nE",
    "git commit -m \"$(cat <<'EOF'\nDon't break it (yet\nEOF\n)\" && git push", ""]


STARTED_BLOCKED = r"""
cmd /c del work.txt
cmd.exe /C rd /s /q src
cmd //c 'del /q src'
cmd /s /c "rmdir /s /q src"
cmd /d /s /c erase a.txt
cmd /c git push --force
cmd /c 'if exist a.txt del a.txt'
cmd /c "if exist src rd /s /q src"
cmd /c 'if not exist b del a.txt'
cmd /c 'if "%X%"=="1" del a.txt'
cmd /c 'if exist src (rd /s /q src) else del b'
cmd /c 'if exist node_modules (echo no) else (del b)'
cmd /c 'for %f in (*.txt) do del %f'
cmd /c 'for /d %d in (*) do rd /s /q %d'
cmd /c 'for /d %d in (*) do @if exist %d rd /s /q %d'
cmd /c '@del a.txt'
cmd /c 'call del a.txt'
cmd /c 'd^el a.txt'
cmd /c '"del" a.txt'
cmd /cdel a.txt
cmd /c 'del/q a.txt'
cmd /c 'cd src && del a.txt'
cmd /c 'echo x & del a.txt'
cmd /c 'dir | del a.txt'
cmd /c 'start /wait cmd /c del a.txt'
cmd /c start /wait cmd /c del a.txt
cmd /c 'format d:'
cmd /c 'del %USERPROFILE%\notes.txt'
cmd /c 'del %TEMP%\..\a.txt'
winpty cmd /c del a.txt
echo 'del src' | cmd
npm test && cmd /c del a.txt
powershell -Command Remove-Item src
powershell.exe -NoProfile -ExecutionPolicy Bypass -c 'Remove-Item -Recurse src'
powershell -exec bypass -c 'Remove-Item src'
powershell -Exec Bypass -Command "Remove-Item -Recurse src"
powershell -nop -exec bypass Remove-Item src
powershell -win hidden -c 'Remove-Item src'
powershell -v 5 -c 'del a'
pwsh -settingsfile x.json -c 'del a'
pwsh -custompipename x -c 'del a'
pwsh -c 'ls; ri src'
powershell 'Remove-Item src'
powershell -NoProfile "Get-ChildItem | Remove-Item"
pwsh -Command 'git reset --hard'
powershell -e not-readable
echo 'Remove-Item src' | powershell -
powershell -c "[IO.File]::Delete('a.txt')"
powershell -c "(Get-Item a.txt).Delete()"
powershell -c "iex 'Remove-Item src'"
powershell -c 'powershell -c "cmd /c del a"'
cmd /c 'if exist x cd %TEMP% & del a.txt'
cmd /c 'setlocal & cd %TEMP% & endlocal & del a.txt'
cmd /c 'set TEMP=src& del %TEMP%\a'
cmd /c 'del,a.txt'
cmd /c 'cd %TEMP% & del a.txt'
cmd /c 'start /b del a'
start cmd /c del a.txt
wsl rm -rf src
robocopy empty src /MIR
powershell "Remove-Item build.ps1"
powershell "del a.ps1"
powershell -in text -c 'rm a'
""".strip().splitlines()
STARTED_ALLOWED = r"""
cmd /c dir
cmd /c 'npm test'
cmd.exe /c echo del
cmd /c 'echo (del) x'
cmd /c rmdir /s /q node_modules
cmd /c 'rd /s /q node_modules 2>nul'
cmd /c 'if exist node_modules rd /s /q node_modules'
cmd /c 'del %TEMP%\x.log'
cmd /c python -m pytest
cmd /c git commit -m 'fix; rm old stuff'
cmd /c git commit -m 'Clean up (del key) handling'
cmd /c 'git log --pretty="%h (rm)"'
cmd /c 'python -c "x=1; del x"'
cmd /c 'for %f in (del rm) do echo %f'
cmd /c 'type a.txt > b.txt'
powershell -Command Get-ChildItem
pwsh -NoProfile -c 'Get-Process | Format-Table'
powershell -File build.ps1
powershell -ExecutionPolicy Bypass -File build.ps1
pwsh --version
powershell -Version 5 -c ls
pwsh /Users/me/deploy.ps1 -e prod
pwsh -NoProfile /srv/x.ps1 -enc utf8
pwsh ./deploy.ps1 -e prod
powershell -c "git commit -m 'Handle key (del) press'"
powershell -c "rg '(rm|del)' src"
powershell -c "rg 'format|rm ' src"
powershell -c "node -e 'cache.delete()'"
powershell -c 'rm $env:TEMP/x.log'
powershell -c "Remove-Item -WhatIf src"
robocopy src out /E
wsl ls
start notepad
cmd /c 'cd /d %TEMP% && del a.txt'
powershell ./build.ps1 -Clean
""".strip().splitlines()
POWERSHELL_BLOCKED = [
    "Remove-Item -WhatIf:$false src", "& \"Remove-Item\" src", "Microsoft.PowerShell.Management\\Remove-Item src", "$x=Remove-Item src", "$x = Remove-Item src", "gci | % Delete",
    "gci | % { Remove-Item $_ }", "gci | ForEach-Object { $_.Delete() }", "'del a' | iex", "if ($a) { del b }", "if (Test-Path src) { Remove-Item -Recurse src }", "try { ri a } catch { }",
    "Remove-Item node_modules, src", "Remove-Item $path", "Remove-Item \"$env:TEMP\\..\\a\"", "Remove-Item -Path src -ErrorAction SilentlyContinue", "rm -r src 2>$null",
    "Rem`ove-Item src", "\"$(Remove-Item src)\"", "echo ok # no\nrm src", "Start-Process cmd -ArgumentList '/c del a.txt'", "Start-Process powershell '-c Remove-Item src'",
    "cmd /c 'rd /s /q src'", "bash -c 'rm -rf src'", "git push --force", "cd src; git reset --hard", "Clear-Content a.txt", "Format-Volume D", "Clear-RecycleBin -Force",
    "[System.IO.Directory]::Delete('src', $true)", "function x { del a }", "@'\ntext\n'@; del a", "Set-Content ~/.claude/settings.json '{}'", "'{}' > ~/.claude/settings.json",
    "Copy-Item a.json $HOME/.claude/settings.json", "return Remove-Item a",
    "[IO.File]::WriteAllText(\"$HOME/.claude/settings.json\", '{}')", "$tmp='src'; rm \"$tmp/a\"", "$temp = Get-Location; rm $temp/src", "$env:TEMP='src'; rm $env:TEMP/a", "Set-Item env:TEMP src; rm $env:TEMP/a", "Push-Location $env:TEMP; ls; Pop-Location; Remove-Item src",
    "if (Test-Path nope) { cd $env:TEMP }; rm -r src", "function f { cd $env:TEMP }; rm src", "try { cd $env:TEMP } catch {}; rm src", "$x=@'\nit's fine\n'@\nrm src", "rm node_modules,(gi src)",
    "rm node_modules (gi src)", "rm /tmp/$(Get-X)/../../src", "powershell 'del a; del b.ps1'", "Copy-Item -Destination ~/.claude/settings.json -Path a", "Copy-Item a -Destination:$HOME/.claude/settings.json",
    "'x' | Tee-Object -FilePath ~/.claude/settings.json", "$p = \"$HOME/.claude/settings.json\"; '{}' | Set-Content $p", "New-Item -Path ~/.claude -Name settings.json -Force", "gci | foreach Delete",
    "rm node_modules -LiteralPath:src", "\"$( \"$( \"$( \"$( \"$( \"$( \"$( [IO.File]::Delete('a') )\" )\" )\" )\" )\" )\" )\"", "for f in *; do rm -rf \"$f\"; done", "while read f; do rm $f; done < x",
    "if [ -e a ]; then rm a; fi", "Remove-Item $dir/../node_modules", "Remove-Item Env:FOO, src", "$d='node_modules'; foreach ($d in gci) { rm $d }",
    "git push origin $(git branch --show-current) --force", "git -C $(pwd) reset --hard", "git -C ${PWD} reset --hard", "git reset $(git merge-base main HEAD) --hard", "git checkout $(git rev-parse HEAD) -- .",
    "git push origin HEAD:refs/heads/${b} --force", "git push origin HEAD@{0}:main --force", "find $(pwd) -name x -delete", "rsync -a $(pwd)/ x/ --delete", "docker run -v ${PWD}:/w x rm -rf /w/src",
    "sed -i 's/a/b/' $(x) ~/.claude/settings.json", "git push origin (git branch --show-current) --force", "git -C (Get-Location) clean -fd", "Copy-Item (x) ~/.claude/settings.json",
    "git push origin $(echo ')') --force", "echo (rm src)", "ls -Path (Remove-Item src) -Force", "echo $(rm src) a", "$x = $(rm src)", "& { param($p) rm $p } src", "& { param ($p) rm $p } src", "& { param([string]$p) git -C $p reset --hard } .",
    "& { [CmdletBinding()] param($p) rm $p } src", "Invoke-Command -ScriptBlock { param($p) Remove-Item $p -Recurse } -ArgumentList 'src'", "function Clean { param($p) Remove-Item $p }",
    "Start-Job -ScriptBlock { param($d) Remove-Item -Recurse -Force $d } -ArgumentList src", "param($p = (rm src))", "git push --param (x) --force", "cd $env:TEMP; C:; rm src", "$x -and (cd $env:TEMP); rm src", "$env:TEMP,$x='src',1; rm $env:TEMP/a", "Set-Item Env:TEMP src; rm $env:TEMP/a",
    "New-Item -Path Env:TEMP -Value src -Force; rm $env:TEMP/a", "if ($a) { ls (cd $env:TEMP) }; rm src", "((((((((((((rm src))))))))))))"]
POWERSHELL_ALLOWED = [
    "git commit -m \"Fix crash (rm of empty list)\"", "rg '(rm|del)' .", "@'\ndel x\n'@ | python -", "git commit -m \"one\nformat the code\nrm it\"", "python -c \"d={}; del d\"",
    "Select-String -Pattern 'x.Delete()' a.cs", "rg \"\\.Delete()\" src", "node -e \"new Map().delete()\"", "Remove-Item -Recurse -Force node_modules -ErrorAction SilentlyContinue",
    "rm -r node_modules 2>$null", "rm $env:TEMP/x.log", "Remove-Item \"$env:TEMP\\made\\x\" -Recurse", "Remove-Item src -WhatIf", "# rm src", "<# rm src #> ls", "npm run format",
    "$rm = 1; $rm", "Get-Content a | Set-Content b.txt", "if (Test-Path node_modules) { rm -r node_modules }", "ls | % { $_.Name }", "Write-Host 'rm src'", "npm test; if ($?) { npm run build }",
    "Get-ChildItem -Filter del", "foreach ($f in 1..3) { echo $f }", "Copy-Item a b", "mkdir made", "$items.Remove('x')", "New-Item -ItemType Directory made", "git rm --cached a.txt",
    "Start-Process notepad -ArgumentList 'del.txt'", "python - <<'x'",
    "[pscustomobject]@{\n  Format = 'json'\n}", "[IO.File]::WriteAllText('a.txt', 'x')", "$x=@'\nDon't do it\nrm old files\n'@", "$o = @{ Name = 'a'; Format = 'x' }", "$o = @{\n Name = 'a'\n Format = 'x'\n}", "Remove-Item -Recurse \"$PSScriptRoot/node_modules\"",
    "Remove-Item -Recurse $dir\\node_modules", "Remove-Item Env:FOO", "Push-Location src; npm test; Pop-Location", "cd $env:TEMP; rm a.txt", "echo a | sort \"$(Get-Date)\"",
    "for f in *; do echo \"$f\"; done", "New-Item -Path src -Name a.txt", "'a' | Tee-Object -FilePath out.txt",
    "Set-Content $env:TEMP\\a.py 'x'; python $env:TEMP\\a.py; Remove-Item $env:TEMP\\a.py", "New-Item -ItemType Directory \"$env:TEMP\\w\"; Remove-Item -Recurse \"$env:TEMP\\w\"",
    "git push origin $(git branch --show-current)", "git log HEAD@{1}..HEAD", "Write-Host (Get-Date)", "if ((Test-Path a) -and (-not (Test-Path b))) { npm test }", "echo ${env:PATH}", "& { param($p) npm run $p } build", "node app.js --param (Get-Date)",
    "Set-Content a.md @'\nWe're done\nrm old\n'@", "$a = @(1, 2, (3 + 4)); $a.Count", "Copy-Item (Join-Path src a) (Join-Path out a)"]


class EraseTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = Path(folder.name).resolve()
        self.home, self.temporary = base / "home", base / "temporary"
        self.work, self.state = self.home / "htmlcov/my app", self.home / "Library/XOVA/state"  # A folder above that only sounds like a cache.
        for path in (self.work / "src", self.work / "node_modules", self.home / "packages/lib", self.state, self.home / ".claude/rules",
                     self.home / ".codex", self.temporary / "repo/.git"):
            path.mkdir(parents=True)
        (self.home / ".claude/settings.json").write_text("{}")
        (self.work / "node_modules/lib").symlink_to(self.home / "packages/lib")
        (self.work / ".gitignore").write_text("build/\n/.venv\n.env\n")
        (self.work / "dist").mkdir()
        (self.temporary / "link").symlink_to(self.work)
        for change in (patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}),
                       patch.object(erase, "temporary", lambda: {self.temporary}),
                       patch.object(windows_words.tempfile, "gettempdir", lambda: str(self.temporary))):
            change.start()
            self.addCleanup(change.stop)

    def erases(self, command, cwd=None):
        for word, path in (("@TEMP", self.temporary), ("@STATE", self.state), ("@HOME", self.home)):
            command = command.replace(word, path.as_posix().replace(" ", "\\ "))  # As a person writes a path with a space.
        return erase.erases(command, cwd or self.work, self.state)

    def test_every_erasing_command_is_seen(self):
        self.assertEqual([c[:90] for c in BLOCKED if not self.erases(c)], [])

    def test_ordinary_commands_are_left_alone(self):
        self.assertEqual([c[:90] for c in ALLOWED if self.erases(c)], [])

    def test_a_session_that_starts_in_a_temporary_folder_spares_nothing_elsewhere(self):
        for command in ("cd ~/Documents && rm -rf plans", "rm -rf $HOME/Documents", "D=~/app; rm -rf $D", "export R=~/app; rm -rf $R/src",
                        "R=~/app\ncd \"$R\" && rm -rf src", "D=~/app; git -C $D reset --hard", "ln -s ~/app && rm -rf app/", "find ~/Documents -name plans -exec rm -rf {} +",
                        "sh -c 'cd ~ && rm -rf x'"):
            assert self.erases(command, self.temporary / "repo"), command
        assert not self.erases("rm -rf made", self.temporary / "repo")

    def test_powershell(self):
        for command in ("Remove-Item -Recurse -Force src", "ls; rmdir /s /q src", "del /s src", "Get-ChildItem | Remove-Item",
                        "Remove-Item -Recurse node_modules; git reset --hard", "Remove-Item node_modules; git push --force"):
            assert erase.erases(command, self.work, self.state, True), command
        for command in ("Get-ChildItem -Recurse", "Get-Process | Format-Table", "ls | Format-List", "Remove-Item -Recurse -Force node_modules, .next"):
            assert not erase.erases(command, self.work, self.state, True), command

    def test_windows_programs_inside_any_shell(self):
        hide = lambda text: base64.b64encode(text.encode("utf-16-le")).decode()  # noqa: E731
        for command in (*STARTED_BLOCKED, f"powershell -enc {hide('Remove-Item src')}", f"pwsh -EncodedCommand {hide('git push --force')}",
                        f"powershell -exec bypass -enc {hide('Remove-Item src')}", f"powershell -nop -w hidden -e {hide('del src')}"):
            assert self.erases(command), command
        for command in (*STARTED_ALLOWED, f"powershell -enc {hide('Get-ChildItem')}"):
            assert not self.erases(command), command

    def test_powershell_reads_quotes_values_and_options(self):
        for command in POWERSHELL_BLOCKED:
            assert erase.erases(command, self.work, self.state, True), command
        for command in (*POWERSHELL_ALLOWED, f"rm '{self.temporary}/x.log'"):
            assert not erase.erases(command, self.work, self.state, True), command

    def test_long_input_is_judged_in_time(self):
        for text in (">a " * 100_000, "$a " * 300_000, "echo 'x' && " * 20_000, "$(" * 20_000, '"$(' * 20_000, "<<a " * 20_000, "a=1;" * 50_000, "echo {" + "a," * 60_000, "x || cd a; " * 200):
            start = time.monotonic()
            assert self.erases(text + "\nrm -rf src") or text[0] == "<", text[:10]  # There the shell reads it as input too.
            assert time.monotonic() - start < 12, (text[:10], time.monotonic() - start)

    def test_every_beginning_of_a_word_can_repeat(self):
        for word, cmd in (("call ", True), ("if not ", True), ("start /b ", True), ("return ", False), (". ", False), ("else ", True), ("@", True), ("if exist a ", True)):
            start = time.monotonic()
            text = word * 50_000 + "x"
            erase.erases(f"cmd /c '{text}'" if cmd else text, self.work, self.state, not cmd)
            assert time.monotonic() - start < 8, (word, time.monotonic() - start)

    def test_long_windows_input_is_judged_in_time(self):
        for text in ("echo iex " + " " * 100_000 + "x", "\n" * 200_000, "$(" * 50_000, '"$(' * 50_000, "'" * 99_999, "@'\n" * 50_000, "a," * 100_000, "`" * 100_001, "<#" * 100_000,
                     "x.Delete(" * 50_000, "{" * 100_000, ">" * 100_000, "$x=" * 50_000, "&" * 100_000, "-" * 100_000, "si " * 33_000, "sc a " * 20_000, "a (" * 33_000, "a () " * 20_000, "$home " * 16_000, "\n do" * 25_000, "${" * 50_000, "a \"$(' " * 14_000, "`\"" * 50_000):
            for command, windows in ((text, True), ("powershell -c '" + text.replace("'", "") + "'", False), ("cmd /c '" + text.replace("'", "") + "'", False)):
                start = time.monotonic()
                erase.erases(command, self.work, self.state, windows)
                assert time.monotonic() - start < 8, (text[:10], windows, time.monotonic() - start)
        for long in ("echo a; " * 20_000, "\n" * 100_000):
            assert erase.erases(long + "Remove-Item src", self.work, self.state, True), long[:8]

    def test_no_text_makes_it_fail(self):
        for text in ("@'", '@"\n', "&", "&&", "|", ";;", ")", "}", "<#", "#", "`", "$(", '"$(', "%", "=", "$x =", "if", "for", "@", ">", "2>", ".Delete(", "iex", "start", "cmd /c", "cmd /c if",
                     "cmd /c for", "cmd /c ^", "powershell -c", "powershell -enc", "powershell -v", "Remove-Item -ErrorAction"):
            erase.erases(text, self.work, self.state, True)
            self.erases(text)
        for text in ("'", '"', "`", "$(", "${", "<<", "<<EOF", ">", "((", "\\", "a\0b", "$((", "|&", "&>", "for", "env", "xargs", "timeout",
                     "git", "git -c", "rm", "find -exec", "cd -", "$" * 500, "(" * 500):
            self.erases(text)
        assert self.erases("$(" * 50 + "ls" + ")" * 50)  # Too deep to follow.


if __name__ == "__main__":
    unittest.main()
