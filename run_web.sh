#!/bin/bash
echo "============================================"
echo "  PhishGuard India - Web UI Launcher"
echo "============================================"
echo ""
echo "Starting server on http://127.0.0.1:8000 ..."
echo "Browser will open automatically."
echo "Press Ctrl+C to stop the server."
echo ""

# Open browser after 2s in background
(sleep 2 && (open "http://127.0.0.1:8000" 2>/dev/null || xdg-open "http://127.0.0.1:8000" 2>/dev/null)) &

# Run server in foreground
python3 phishguard.py web 8000
