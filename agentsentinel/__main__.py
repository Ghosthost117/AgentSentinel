import argparse
import json
from dataclasses import asdict
from pathlib import Path
from .engine import replay


def main():
    parser = argparse.ArgumentParser(description='Replay synthetic JSONL security audit events')
    parser.add_argument('events', type=Path)
    args = parser.parse_args()
    try:
        events = [json.loads(line) for line in args.events.read_text(encoding='utf-8').splitlines() if line.strip()]
        for finding in replay(events):
            print(json.dumps(asdict(finding), sort_keys=True))
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        parser.exit(2, f'Invalid input: {exc}\n')


if __name__ == '__main__':
    main()
