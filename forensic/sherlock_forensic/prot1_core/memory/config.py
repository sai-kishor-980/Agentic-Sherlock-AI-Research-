from pathlib import Path
# PROJECT PATHS

PROJECT_ROOT = Path(__file__).resolve().parents[4]

VOLATILITY_PATH = Path(__file__).resolve().parents[3] / "vendor" / "volatility3"
VOLATILITY_SCRIPT = VOLATILITY_PATH / "vol.py"

# OUTPUT PATHS

OUTPUT_DIR = (
    PROJECT_ROOT
    / "artifact_extraction"
    / "memory"
    / "output"
)
PLUGIN_OUTPUT_DIR = OUTPUT_DIR / "plugins"
FINAL_OUTPUT_DIR = OUTPUT_DIR / "final"

LOG_DIR = (
    PROJECT_ROOT
    / "artifact_extraction"
    / "memory"
    / "logs"
)

#CONFIGURATION
PLUGIN_FILE = (
    PROJECT_ROOT
    / "artifact_extraction"
    / "memory"
    / "plugins.json"
)


# EXECUTION
# Number of Volatility processes allowed to run simultaneously.
#
# Start conservatively because several Volatility processes
# reading the same RAM image can consume significant resources.
MAX_WORKERS = 1

VOLATILITY_RENDERER = "json"