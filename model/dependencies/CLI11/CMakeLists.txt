include(FetchContent)

# Allow downloads to be turned off (in particular, for targets that don't need it).
option(DOWNLOAD_CLI11 "Download CLI11" ON)

FetchContent_Declare(cli11
  # PR 1472: reject negative unsigned payloads after binary/octal prefixes.
  URL "https://codeload.github.com/CLIUtils/CLI11/tar.gz/f2012bb91b6352abc0e1c1167f46237c45e51b53"
  URL_HASH SHA256=3cae98180623edd9e335aaae52f520f104820e1f29602d9d7d67b2318916eef9
)

if(DOWNLOAD_CLI11)
  if(VOS_MODEL_OFFLINE AND NOT IS_DIRECTORY "${FETCHCONTENT_SOURCE_DIR_CLI11}")
    message(FATAL_ERROR "Offline CLI11 input is missing; run model dependencies first")
  endif()
  FetchContent_MakeAvailable(cli11)
endif()
