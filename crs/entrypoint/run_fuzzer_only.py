"""Credential-free Finder control: run fuzzers and the ordinary replay gate only."""
from __future__ import annotations
import logging
import os
import time

from crs.src.corpus_manager import CorpusManager
from crs.src.fuzz_supervisor import FuzzSupervisor
from crs.src import runtime
from crs.src.limits import env_bool


def main():
    logging.basicConfig(level=logging.INFO)
    runtime.install_sigterm_handler()
    ctx = runtime.boot()
    fuzzer = FuzzSupervisor(ctx.harness, diffs=tuple(ctx.diffs),
        state_root=ctx.agent_work_dir / "state")
    label=os.environ.get("CRS_EVALUATION_CONTROL_LABEL","FUZZER_ONLY")
    logging.info("Finder evaluation control: %s",label)
    try:
        fuzzer.start_all()
        corpus=CorpusManager(ctx.harness,ctx.agent_work_dir/"state",fuzzer.use_afl)
        corpus.import_boot_seeds(ctx.seeds)
        if env_bool("CRS_FUZZER_ONLY_OFFLINE_CORPUS",False):
            selected=corpus.import_offline_corpus()
            retained=corpus.flush_pending()
            corpus.record_offline_retained(retained)
            logging.info("offline corpus control selected=%d retained=%d",selected,retained)
        else:
            corpus.flush_pending()
        while not ctx.budget.expired():
            fuzzer.poll()
            time.sleep(2)
    finally:
        fuzzer.stop()
        ctx.close()


if __name__ == "__main__":
    main()
