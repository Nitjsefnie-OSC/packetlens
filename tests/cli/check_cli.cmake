# Runs "packetlens --read <INPUT>" or "packetlens <ARGUMENTS>" and checks the exit code, stdout and stderr.
#
# Required: PROGRAM, EXPECTED_EXIT, EXPECTED_STDERR (a regular expression),
#           and either INPUT or ARGUMENTS
# Optional: EXTRA_ARGUMENTS appends arguments to the command.
#           EXPECTED_STDOUT_FILE. Without it, stdout must be empty.
#           WRITE_STDOUT_TO sends stdout to a file instead of checking it.
#           WRITE adds "--write <WRITE>". The file is deleted first, so it must not be a device.
#           EXPECTED_WRITTEN_FILE is the text that "--read <WRITE>" must print afterwards.
#           UNCHANGED is a file that must not change. It starts as a copy of UNCHANGED_COPY_OF.
#           LINK_TO_INPUT makes WRITE a link to INPUT. The value is "symbolic" or "hard".

if(NOT DEFINED ARGUMENTS)
    if(NOT DEFINED INPUT)
        message(FATAL_ERROR "INPUT or ARGUMENTS must be set")
    endif()
    set(ARGUMENTS --read "${INPUT}")
endif()
if(DEFINED EXTRA_ARGUMENTS)
    list(APPEND ARGUMENTS ${EXTRA_ARGUMENTS})
endif()
if(DEFINED WRITE)
    list(APPEND ARGUMENTS --write "${WRITE}")
endif()

foreach(name PROGRAM EXPECTED_EXIT EXPECTED_STDERR)
    if(NOT DEFINED ${name})
        message(FATAL_ERROR "${name} is not set")
    endif()
endforeach()

# An earlier run can leave these files, also as links to each other.
if(DEFINED WRITE)
    file(REMOVE "${WRITE}")
endif()
if(DEFINED UNCHANGED)
    file(REMOVE "${UNCHANGED}")
    configure_file("${UNCHANGED_COPY_OF}" "${UNCHANGED}" COPYONLY)
endif()
if(DEFINED LINK_TO_INPUT)
    if(LINK_TO_INPUT STREQUAL "symbolic")
        file(CREATE_LINK "${INPUT}" "${WRITE}" SYMBOLIC)
    else()
        file(CREATE_LINK "${INPUT}" "${WRITE}")
    endif()
endif()

set(stdout "")
if(DEFINED WRITE_STDOUT_TO)
    set(stdout_option OUTPUT_FILE "${WRITE_STDOUT_TO}")
else()
    set(stdout_option OUTPUT_VARIABLE stdout)
endif()

execute_process(
    COMMAND "${PROGRAM}" ${ARGUMENTS}
    RESULT_VARIABLE exit_code
    ${stdout_option}
    ERROR_VARIABLE stderr
)

set(expected_stdout "")
if(DEFINED EXPECTED_STDOUT_FILE)
    file(READ "${EXPECTED_STDOUT_FILE}" expected_stdout)
    # Git may check the file out with CRLF line endings.
    string(REPLACE "\r\n" "\n" expected_stdout "${expected_stdout}")
endif()

# Report every mismatch before failing.
set(failed FALSE)
if(NOT "${exit_code}" STREQUAL "${EXPECTED_EXIT}")
    message(SEND_ERROR "exit code: expected ${EXPECTED_EXIT}, got ${exit_code}")
    set(failed TRUE)
endif()
if(NOT "${stdout}" STREQUAL "${expected_stdout}")
    message(SEND_ERROR "stdout: expected\n[${expected_stdout}]\ngot\n[${stdout}]")
    set(failed TRUE)
endif()
if(NOT "${stderr}" MATCHES "${EXPECTED_STDERR}")
    message(SEND_ERROR "stderr: expected a match for ${EXPECTED_STDERR}, got\n[${stderr}]")
    set(failed TRUE)
endif()
if(DEFINED EXPECTED_WRITTEN_FILE)
    execute_process(
        COMMAND "${PROGRAM}" --read "${WRITE}"
        OUTPUT_VARIABLE written
        ERROR_VARIABLE written_error
    )
    file(READ "${EXPECTED_WRITTEN_FILE}" expected_written)
    string(REPLACE "\r\n" "\n" expected_written "${expected_written}")
    if(NOT "${written}${written_error}" STREQUAL "${expected_written}")
        message(SEND_ERROR
            "written file: expected\n[${expected_written}]\ngot\n[${written}${written_error}]")
        set(failed TRUE)
    endif()
endif()
if(DEFINED UNCHANGED)
    file(SHA256 "${UNCHANGED_COPY_OF}" expected_hash)
    file(SHA256 "${UNCHANGED}" hash)
    if(NOT hash STREQUAL expected_hash)
        message(SEND_ERROR "${UNCHANGED} has changed")
        set(failed TRUE)
    endif()
endif()
if(failed)
    message(FATAL_ERROR "CLI check failed")
endif()
