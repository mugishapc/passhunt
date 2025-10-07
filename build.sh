#!/bin/bash

echo "🔑 Installing PassHunt Network Password Scanner..."
echo "=================================================="

# Check if Python3 is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Python3 is required but not installed. Please install Python 3.7 or higher."
    exit 1
fi

# Check Python version
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "✓ Python $PYTHON_VERSION detected"

# Create virtual environment
echo "Creating virtual environment..."
python3 -m venv passhunt-env

# Activate virtual environment
echo "Activating virtual environment..."
source passhunt-env/bin/activate

# Install package
echo "Installing PassHunt..."
pip install -e .

# Make sure the package is properly installed
if command -v passhunt &> /dev/null; then
    echo ""
    echo "🎉 Installation successful!"
    echo ""
    echo "USAGE EXAMPLES:"
    echo "  passhunt scan                    # Scan your local network"
    echo "  passhunt scan -n 192.168.1.0/24 # Scan specific network"
    echo "  passhunt target 192.168.1.1     # Scan specific device"
    echo "  passhunt quick                  # Quick router scan"
    echo ""
    echo "To use PassHunt, always activate the virtual environment first:"
    echo "  source passhunt-env/bin/activate"
    echo ""
else
    echo "❌ Installation failed. Please check the errors above."
    exit 1
fi