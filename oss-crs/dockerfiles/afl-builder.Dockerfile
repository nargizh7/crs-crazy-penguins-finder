# AFL++ build: AFL-instrumented harnesses (OSS-Fuzz FUZZING_ENGINE=afl) for the
# runner's afl-fuzz path. Selected via the `afl-build` phase in oss-crs/crs.yaml.
# The AFL++ toolchain ships in the OSS-Fuzz base-builder, so no extra install.
ARG target_base_image
FROM $target_base_image

# Install libCRS
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh

# Newer pinned AFL++ (5.x bug-pass oracles + tightness scheduling) built at image
# time against this image's LLVM, fail-open: if it does not build, the
# base-image toolchain stays and the afl-build phase is unchanged. Image-build
# time is not charged against the run budget (finals Q&A 2026-11-03). Set
# AFLPP_UPGRADE=0 to skip, AFLPP_VERSION to pin a different tag.
ARG AFLPP_VERSION=v5.03c
ARG AFLPP_UPGRADE=1
COPY builder/build_aflpp_toolchain /usr/local/bin/build_aflpp_toolchain
RUN chmod +x /usr/local/bin/build_aflpp_toolchain \
    && AFLPP_VERSION="$AFLPP_VERSION" AFLPP_UPGRADE="$AFLPP_UPGRADE" build_aflpp_toolchain

# NB: do NOT name this `compile_afl` — OSS-Fuzz's `compile` sources
# `compile_${FUZZING_ENGINE}` (i.e. `compile_afl`), so that name self-recurses.
COPY builder/build_afl /usr/local/bin/build_afl

CMD ["build_afl"]
