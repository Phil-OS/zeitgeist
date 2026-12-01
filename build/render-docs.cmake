cmake_minimum_required(VERSION 3.20)

find_program(PANDOC_EXECUTABLE NAMES pandoc REQUIRED)
set(root "${CMAKE_CURRENT_LIST_DIR}/..")
set(output "${CMAKE_CURRENT_LIST_DIR}/out/docs")

# Render a standalone HTML page under the same relative directory as its Markdown source.
function(render_markdown page title)
    get_filename_component(directory "${page}" DIRECTORY)
    get_filename_component(name "${page}" NAME_WE)
    file(MAKE_DIRECTORY "${output}/${directory}")
    execute_process(
        COMMAND "${PANDOC_EXECUTABLE}" --from=gfm --standalone --fail-if-warnings
            --metadata "pagetitle:${title}"
            --lua-filter "${CMAKE_CURRENT_LIST_DIR}/docs-links.lua"
            "${root}/${page}" --output "${output}/${directory}/${name}.html"
        COMMAND_ERROR_IS_FATAL ANY)
endfunction()

render_markdown(README.md "Zeitgeist")
render_markdown(build/README.md "Build Zeitgeist")
render_markdown(build/THIRD-PARTY-NOTICES.md "Third-party notices")
render_markdown(docs/usage.md "Using Zeitgeist")
render_markdown(docs/windows-service.md "Windows listener")
render_markdown(docs/linux-helper.md "Install the Linux helper")

file(COPY "${CMAKE_CURRENT_LIST_DIR}/CMakeLists.txt"
    "${CMAKE_CURRENT_LIST_DIR}/WinDivert.LICENSE" "${CMAKE_CURRENT_LIST_DIR}/BoringSSL.LICENSE"
    DESTINATION "${output}/build")
message(STATUS "Zeitgeist HTML documentation: ${output}/README.html")
