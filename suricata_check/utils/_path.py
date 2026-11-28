import logging
import os

import click

__all__ = [
    "find_rules_file",
]

_logger = logging.getLogger(__name__)


def find_rules_file(root: str) -> str:
    """Find the Suricata rules file in the given directory.

    Returns an absolute path to the rules file.
    """
    if not os.path.exists(root):
        msg = f"Error: {root} does not exist."
        _logger.critical(msg)
        raise click.BadParameter(f"Error: {msg}")

    is_root_dir = os.path.isdir(root)
    if not root.endswith(".rules") and not is_root_dir:
        msg = f"Error: {root} is not a rules file or directory."
        _logger.critical(msg)
        raise click.BadParameter(f"Error: {msg}")

    if not is_root_dir:
        rules_file = root
    else:
        full_path = os.path.abspath(root)
        _logger.info("Searching for Suricata rules file in %s", full_path)

        rules_files: list[str] = []
        for path, _, files in os.walk(full_path):
            for file in files:
                if file.endswith(".rules"):
                    rules_files.append(os.path.join(path, file))

        if len(rules_files) == 0:
            msg = f"No Suricata rules file found in {full_path}"
            _logger.critical(msg)
            raise click.BadParameter(f"Error: {msg}")
        if len(rules_files) > 1:
            msg = f"Multiple Suricata rules files found in {full_path}\n" + "\n".join(
                rules_files,
            )
            _logger.critical(msg)
            raise click.BadParameter(f"Error: {msg}")

        rules_file = rules_files[0]

    _logger.debug("Found Suricata rules file: %s", rules_file)

    return rules_file
