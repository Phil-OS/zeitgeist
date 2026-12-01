-- Point relative Markdown links at their rendered HTML pages while preserving anchors.
function Link(link)
    if link.target:match("^%a[%w+.-]*:") or link.target:sub(1, 1) == "/" then
        return
    end
    link.target = link.target:gsub("%.md$", ".html"):gsub("%.md#", ".html#")
    return link
end
