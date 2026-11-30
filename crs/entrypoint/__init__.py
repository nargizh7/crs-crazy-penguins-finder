"""Run-phase entrypoints, selected by entrypoint.sh via $CRS_ENTRYPOINT.

Every file here is a thin launcher or startup selector. Workflow bodies live in
``crs.src``; isolated probe bodies live in ``crs.tools.probes``. ``idle`` boots
then sleeps for manual ``docker exec`` tool use. Build-phase scripts
(``compile_*``/``build_afl``) live in the top-level ``builder/`` directory.
"""
