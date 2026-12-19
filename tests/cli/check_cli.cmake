# Runs "packetlens --read <INPUT>" or "packetlens <ARGUMENTS>" and checks the exit code, stdout and stderr.
#
# Required: PROGRAM, EXPECTED_EXIT, EXPECTED_STDERR (a regular expression),
#           and either INPUT or ARGUMENTS
# Optional: EXTRA_ARGUMENTS appends arguments to the command.
#           EXPECTED_STDOUT_FILE. Without it, stdout must be empty.
#           WRITE_STDOUT_TO sends stdout to a file instead of checking it.

if(NOT DEFINED ARGUMENTS)
    if(NOT DEFINED INPUT)
        message(FATAL_ERROR "INPUT or ARGUMENTS must be set")
    endif()
    set(ARGUMENTS --read "${INPUT}")
endif()
if(DEFINED EXTRA_ARGUMENTS)
    list(APPEND ARGUMENTS ${EXTRA_ARGUMENTS})
endif()

foreach(name PROGRAM EXPECTED_EXIT EXPECTED_STDERR)
    if(NOT DEFINED ${name})
        message(FATAL_ERROR "${name} is not set")
    endif()
endforeach()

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
if(failed)
    message(FATAL_ERROR "CLI check failed")
endif()
