@echo off
echo ====================================
echo  Build SOC Scan Tool
echo ====================================

echo Etape 1 : Verification de config.py...
python -c "from config import PUBLIC_KEY_PEM; assert 'REMPLACER' not in PUBLIC_KEY_PEM, 'config.py non configure !'" 2>nul
if errorlevel 1 (
    echo ERREUR : Remplissez config.py avec votre cle publique et vos parametres email.
    pause
    exit /b 1
)

echo Etape 2 : Compilation avec PyInstaller...
pyinstaller --onefile --noconsole --name "SOC-Scanner" --add-data "config.py;." main.py

echo.
echo ====================================
echo  Exe genere : dist\SOC-Scanner.exe
echo  A envoyer au client pour execution.
echo ====================================
pause
