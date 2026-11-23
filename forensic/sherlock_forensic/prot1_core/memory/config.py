from pathlib import Path
# PROJECT PATHS

PROJECT_ROOT = Path(__file__).resolve().parents[4]

VOLATILITY_PATH = Path(__file__).resolve().parents[3] / "vendor" / "volatility3"
VOLATILITY_SCRIPT = VOLATILITY_PATH / "vol.py"

from pathlib import Path

# MODULE PATH
MEMORY_MODULE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = Path(__file__).resolve().parents[4]

VOLATILITY_PATH = Path(__file__).resolve().parents[3] / "vendor" / "volatility3"
VOLATILITY_SCRIPT = VOLATILITY_PATH / "vol.py"

# OUTPUT PATHS
OUTPUT_DIR = MEMORY_MODULE_DIR / "output"
PLUGIN_OUTPUT_DIR = OUTPUT_DIR / "plugins"
FINAL_OUTPUT_DIR = OUTPUT_DIR / "final"

LOG_DIR = MEMORY_MODULE_DIR / "logs"

# CONFIGURATION
PLUGIN_FILE = MEMORY_MODULE_DIR / "plugins.json"


# EXECUTION
# Number of Volatility processes allowed to run simultaneously.
#
# Start conservatively because several Volatility processes
# reading the same RAM image can consume significant resources.
MAX_WORKERS = 1

VOLATILITY_RENDERER = "json"