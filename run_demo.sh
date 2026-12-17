#!/bin/bash
python3 phishguard.py url "http://sbi-secure-login.xyz/verify"
python3 phishguard.py email sample_phish.eml
python3 phishguard.py email sample_legit.eml
