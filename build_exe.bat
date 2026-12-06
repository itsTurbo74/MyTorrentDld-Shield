@echo off
setlocal
cd /d "%~dp0"
python main.py --make-icon
pyinstaller --noconfirm --onefile --windowed ^
  --name MyTorrentDld-Shield ^
  --icon=app_icon.ico ^
  --add-data "app_icon.ico;." ^
  --add-data "rules;rules" ^
  --collect-all libtorrent ^
  --collect-all yara ^
  --hidden-import clamd ^
  main.py

powershell -NoProfile -Command "Compress-Archive -Force -Path 'dist\MyTorrentDld-Shield.exe','README.md','LICENSE' -DestinationPath 'MyTorrentDld-Shield-v2.0-Windows-EXE.zip'"
powershell -NoProfile -Command "Compress-Archive -Force -Path 'main.py','MyTorrentDld-Shield.py','torrent_core','ui','tests','rules','requirements.txt','README.md','LICENSE','build_exe.bat' -DestinationPath 'MyTorrentDld-Shield-v2.0-Dev-Source.zip'"
echo.
echo Built EXE and both release ZIP packages!
pause
