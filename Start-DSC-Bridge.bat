@echo off
:: Launch DSC Bridge as Administrator (required for URL ACL registration on port 1620)
powershell -Command "Start-Process powershell -ArgumentList '-ExecutionPolicy Bypass -NoExit -File ""%~dp0dsc-bridge.ps1""' -Verb RunAs"
