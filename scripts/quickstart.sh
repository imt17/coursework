#!/bin/bash
# Quick Start Script for Host-Based Monitoring Agent

echo "=================================================="
echo "Host-Based Monitoring Agent - Quick Start"
echo "=================================================="
echo ""

# Check Python version
echo "Checking Python version..."
PYTHON_VERSION=$(python3 --version 2>&1 | grep -oP '(?<=Python )\d+\.\d+')
REQUIRED_VERSION="3.10"

if [ "$(printf '%s\n' "$REQUIRED_VERSION" "$PYTHON_VERSION" | sort -V | head -n1)" = "$REQUIRED_VERSION" ]; then 
    echo "✓ Python $PYTHON_VERSION detected (>= 3.10 required)"
else
    echo "✗ Python $PYTHON_VERSION detected - Python 3.10+ required"
    exit 1
fi

echo ""
echo "Running system tests..."
python3 tests/test_agent.py

if [ $? -ne 0 ]; then
    echo ""
    echo "✗ Tests failed. Please check the error messages above."
    exit 1
fi

echo ""
echo "=================================================="
echo "Setup Complete!"
echo "=================================================="
echo ""
echo "Next steps:"
echo ""
echo "1. Initialize baseline:"
echo "   python3 main.py init-baseline"
echo ""
echo "2. Run security scan:"
echo "   python3 main.py scan"
echo ""
echo "3. Check status:"
echo "   python3 main.py status"
echo ""
echo "4. Export logs:"
echo "   python3 main.py export-logs --output alerts.json"
echo ""
echo "For detailed documentation, see:"
echo "  - README.md      : Project overview"
echo "  - USAGE.md       : Usage examples"
echo "  - TECHNICAL.md   : Technical documentation"
echo ""
