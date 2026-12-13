include(FetchContent)

# Allow downloads to be turned off (in particular, for targets that don't need it).
option(DOWNLOAD_CLI11 "Download CLI11" ON)

FetchContent_Declare(cli11
  # PR 1472: reject negative unsigned payloads after binary/octal prefixes.
  URL "https://codeload.github.com/CLIUtils/CLI11/tar.gz/e0081476ab5ce61a4efc2d8e7f3196a9cb3f137f"
  URL_HASH SHA256=123c11c147b8e24856ffd6538329e32aab3304908417821407f2d80b195143b5
)

if(DOWNLOAD_CLI11)
  if(VOS_MODEL_OFFLINE AND NOT IS_DIRECTORY "${FETCHCONTENT_SOURCE_DIR_CLI11}")
    message(FATAL_ERROR "Offline CLI11 input is missing; run model dependencies first")
  endif()
  FetchContent_MakeAvailable(cli11)
endif()
