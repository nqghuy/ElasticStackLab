"""
main.py
 
Usage:
    python3 main.py                          # run all pending tests (resume by default)
    python3 main.py --fresh                  # wipe previous results and logs, start over
    python3 main.py --plan other.json
    python3 main.py -t T1053.005             # writes output/results_T1053.005.jsonl + results.jsonl
"""

import argparse
import logging
import sys
import time

from pipeline import atomic_runner, elastic_client, result_store, test_planner
from pipeline.config import load_settings
from pipeline.models import TestResult
from datetime import datetime, timezone, timedelta

logger = logging.getLogger("pipeline")

def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler("logs/pipeline.log", encoding="utf-8"),
        ],
    )

def run_pipeline(settings, plan_path: str, technique_filter: set[str] | None, fresh: bool = False) -> None:
    st = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    if fresh:
        logger.info("Fresh run requested, clearing previous results")
        result_store.reset(technique_filter)

    rule_map = elastic_client.get_rule_mapping(settings)
    tests = test_planner.pending_tests(plan_path, technique_filter)
    if not tests:
        logger.info("Nothing to run, all tests already have results")
        return

    logger.info("Running %d tests", len(tests))
    timings = atomic_runner.run_atomic_tests(settings, tests)
    all_tests = []

    for test in tests:
        key = (str(test.technique), int(test.test_number))
        timing = timings.get(key, {})
        start = timing.get("start_time")
        end = timing.get("end_time")
        status = timing.get("status", "failed")

        logger.info("%s Test %s: start=%s end=%s status=%s",
                    test.technique, test.test_number, start, end, status)

        has_rule = bool(rule_map.by_technique.get(test.technique, []))
        result_status = "failed" if status == "failed" or not start or not end else (
            "no_rule" if not has_rule else "undetected"
        )

        all_tests.append(TestResult(
            technique=test.technique,
            test_number=test.test_number,
            has_rule=has_rule,
            start_time=start,
            end_time=end,
            alerts=[],
            status=result_status,
        ))

    time.sleep(5)

    if technique_filter is not None:
        trigger_rule_ids = list({
            rule_id
            for technique in technique_filter
            for rule_id in rule_map.by_technique.get(technique, [])
        })
    else:
        trigger_rule_ids = elastic_client.get_all_rules(settings)

    trigger_time = datetime.now(timezone.utc)
    start_time = (trigger_time - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end_time = trigger_time.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    elastic_client.trigger_rules(settings, trigger_rule_ids, start_time, end_time)
    remaining = elastic_client.wait_rules_completed(settings, trigger_rule_ids, end_time)
    if remaining:
        logger.warning("Some rules did not finish in time: %s", remaining)

    all_alerts = elastic_client._fetch_all_alerts_since(settings, st)
    all_tests_results = elastic_client.extract_matching_alert(settings, all_alerts, all_tests)

    logger.info("Tests to match: %d", len(all_tests))
    logger.info("Results to save: %d", len(all_tests_results))
    result_store.replace_all(all_tests_results)
    logger.info("Results saved to %s", result_store.RESULTS_FILE)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", default="tests_plan.json",
                         help="Path to the test plan JSON file")
    parser.add_argument("--fresh", action="store_true",
                         help="Discard previous results and logs, start from scratch")
    parser.add_argument("-t", "--technique", action="append", metavar="TECHNIQUE_ID",
                         help="Only run this technique (e.g. -t T1053.005). Can be given "
                              "multiple times - each technique still gets its own dedicated "
                              "results file. If omitted, every technique in the plan is run.")
    return parser.parse_args()

def main() -> None:
    setup_logging()
    args = parse_args()
    technique_filter = set(args.technique) if args.technique else None

    if technique_filter:
        logger.info("Restricting run to technique(s): %s", sorted(technique_filter))

    settings = load_settings()
    run_pipeline(settings, args.plan, technique_filter, args.fresh)

if __name__ == '__main__':
    main()
