import argparse
import logging


def loglevel(name):
    level = logging.getLevelName(name.upper())
    if not isinstance(level, int):
        raise argparse.ArgumentTypeError("unknown log level: " + name)
    return level
