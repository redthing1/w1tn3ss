set(INSTRAWARE_CORE_SOURCES
    core/cli.cpp
    core/registry.cpp
    core/reporter_text.cpp
    core/runtime.cpp
    core/suite_runner.cpp
    core/verdict.cpp
)

set(INSTRAWARE_PLATFORM_SOURCES
    platform/jit_page_ops.cpp
    platform/signal_context.cpp
    platform/stack_introspection.cpp
)

set(INSTRAWARE_METHOD_SOURCES
    methods/control_flow_methods.cpp
    methods/jit_methods.cpp
    methods/memory_methods.cpp
    methods/normalization_methods.cpp
    methods/register_methods.cpp
    methods/signal_methods.cpp
    methods/stack_methods.cpp
)

set(INSTRAWARE_PROBE_SOURCES
    probes/control_flow_probes.cpp
    probes/normalization_probes.cpp
    probes/probe_utils.cpp
    probes/resilience_probes.cpp
    probes/signal_probes.cpp
)

set(INSTRAWARE_RUNNER_SOURCES
    runner/instraware_qbdi_suite_main.cpp
)

add_executable(
    instraware_qbdi_suite
    ${INSTRAWARE_CORE_SOURCES}
    ${INSTRAWARE_PLATFORM_SOURCES}
    ${INSTRAWARE_METHOD_SOURCES}
    ${INSTRAWARE_PROBE_SOURCES}
    ${INSTRAWARE_RUNNER_SOURCES}
)

w1_target_defaults(instraware_qbdi_suite)

target_include_directories(instraware_qbdi_suite PRIVATE ${CMAKE_CURRENT_LIST_DIR})

set_target_properties(instraware_qbdi_suite PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${samples_output_dir}
)

target_compile_options(instraware_qbdi_suite PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-fno-omit-frame-pointer -fno-optimize-sibling-calls>
    $<$<CXX_COMPILER_ID:MSVC>:/Oy- /Ob0>
)

if(UNIX AND NOT APPLE)
    target_link_libraries(instraware_qbdi_suite PRIVATE pthread)
endif()
