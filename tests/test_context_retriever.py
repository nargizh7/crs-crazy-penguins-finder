from crs.src.context_retriever import SourceContextRetriever


def test_retriever_centers_function_and_bounds_context(tmp_path):
    lines=[f"int filler_{index};" for index in range(220)]
    lines[180]="int parse_packet(const unsigned char *data) { return data[0]; }"
    (tmp_path/"parser.c").write_text("\n".join(lines))
    retriever=SourceContextRetriever(tmp_path)
    retriever.max_bytes=512
    retriever.lines_each=40

    result=retriever.retrieve({"files":["parser.c"],"functions":["parse_packet"]})

    assert len(result)==1
    assert result[0]["start_line"]>1
    assert "parse_packet" in result[0]["text"]
    assert len(result[0]["text"].encode())<=512


def test_retriever_rejects_traversal_and_symlink(tmp_path):
    outside=tmp_path.parent/"outside.c"
    outside.write_text("int secret;")
    (tmp_path/"linked.c").symlink_to(outside)
    retriever=SourceContextRetriever(tmp_path)

    result=retriever.retrieve({
        "files":["../outside.c","linked.c"],
        "functions":[],
    })

    assert result==[]


def test_crash_context_is_bounded_and_path_safe(tmp_path):
    (tmp_path/"parser.c").write_text("\n".join(f"line {i}" for i in range(100)))
    retriever=SourceContextRetriever(tmp_path)
    retriever.max_bytes=1024
    result=retriever.retrieve_for_crash({"faulting_location":"/src/parser.c:50"})
    assert len(result)==1
    assert result[0]["path"]=="parser.c"
    assert "line 49" in result[0]["text"]
    assert len(result[0]["text"].encode())<=1024
    assert retriever.retrieve_for_crash({"faulting_location":"/src/../outside.c:1"})==[]
    assert retriever.retrieve_for_crash({"faulting_location":"/etc/passwd:1"})==[]


def test_context_includes_relevant_definition_and_call_reference(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "parser.c").write_text("#define MAX_PACKET 64\n" +
        "int caller(char *buf) { return parse_packet(buf); }\n" + "\n" * 45 +
        "int parse_packet(char *buf) { return copy_packet(buf, MAX_PACKET); }\n")
    from crs.src.context_retriever import SourceContextRetriever
    retriever = SourceContextRetriever(source, "build-a")
    retriever.lines_each = 20
    result = retriever.retrieve({"files": ["parser.c"], "functions": ["parse_packet"]})
    assert result
    assert "MAX_PACKET" in result[0]["text"]
    assert "caller/callee references" in result[0]["text"]
