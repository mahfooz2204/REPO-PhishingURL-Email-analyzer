@echo off
python phishguard.py url "http://sbi-secure-login.xyz/verify"
python phishguard.py email sample_phish.eml
python phishguard.py email sample_legit.eml
pause
