@echo off
title CK61 ARP - Sincronizacion Dropbox
cd /d "%~dp0"
py "%~dp0servidor_arpegiador.py"
if errorlevel 1 pause
