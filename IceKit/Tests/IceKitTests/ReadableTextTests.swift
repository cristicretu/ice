import Compression
import Foundation
import Testing
@testable import IceKit

@Suite("Readable text")
struct ReadableTextTests {
    private func read(_ text: String, _ type: String? = nil) -> String { ReadableText(Data(text.utf8), type: type).text }
    private func names(_ text: ReadableText) -> [String] { text.names.map { (text.text as NSString).substring(with: $0) } }
    private func squeezed(_ text: String) -> String { text.filter { !$0.isWhitespace } }

    // MARK: JSON

    @Test("JSON is indented, and keeps its order and its numbers")
    func json() {
        let readable = ReadableText(Data(#"{"zebra":1.10,"apple":{"big":12345678901234567890,"none":null},"list":["a","b"],"empty":{},"void":[]}"#.utf8), type: "application/json")
        #expect(readable.text == """
        {
          "zebra": 1.10,
          "apple": {
            "big": 12345678901234567890,
            "none": null
          },
          "list": ["a", "b"],
          "empty": {},
          "void": []
        }
        """)
        #expect(names(readable) == [#""zebra":"#, #""apple":"#, #""big":"#, #""none":"#, #""list":"#, #""empty":"#, #""void":"#])
        #expect(!readable.isCut)
    }

    @Test("JSON is recognised whatever the headers call it", arguments: [nil, "text/plain", "text/html; charset=utf-8", "application/vnd.api+json"])
    func anyType(_ type: String?) {
        #expect(read(#" {"a":[{"b":true}]}"#, type) == "{\n  \"a\": [\n    {\n      \"b\": true\n    }\n  ]\n}")
    }

    @Test("Numbers share a line, long words don't")
    func lists() {
        let numbers = (0..<100).map(String.init).joined(separator: ",")
        #expect(read("{\"n\":[\(numbers)]}").split(separator: "\n").count == 3)
        let word = String(repeating: "w", count: 50)
        #expect(read("[\"\(word)\",\"\(word)\"]") == "[\n  \"\(word)\",\n  \"\(word)\"\n]")
    }

    @Test("JSON that was cut off is laid out as far as it goes")
    func cut() {
        let whole = #"{"days":[{"high":11,"sky":"clear"},{"high":9,"sky":"ra\u00eeny"}],"ok":true}"#
        for count in 2..<whole.utf8.count {
            let readable = ReadableText(Data(whole.utf8.prefix(count)), type: "application/json")
            #expect(readable.isCut, "\(count)")
            #expect(readable.text.hasPrefix("{"), "\(count)")
            if count > 10 { #expect(readable.text.contains("\n  \"days\": ["), "\(count)") }
        }
    }

    @Test("Letters written as codes become letters, and hidden marks stay codes")
    func codes() {
        #expect(read(#"["caf\u00e9 \ud83d\ude00 a\/b","\u202e\u0000\u0022\\ \n\ud83d"]"#) == #"["café 😀 a/b", "\u202e\u0000\u0022\\ \n\ud83d"]"#)
    }

    @Test("Several values, and what sites put in front")
    func several() {
        #expect(read("{\"a\":1}\n{\"a\":2}\n", "application/x-ndjson") == "{\n  \"a\": 1\n}\n{\n  \"a\": 2\n}")
        #expect(read(")]}'\n[1,2]", "application/json") == ")]}'\n[1, 2]")
        #expect(read(#"42["hello",{"a":1}]"#, "application/json").hasPrefix("42\n[\n  \"hello\",\n  {"))
    }

    @Test("What only looks like JSON is left alone", arguments: ["[INFO] started", "{ color: red }", "[1] first\n[2] second", "{\"a\":1}}", "[1,]", "{\"a\" 1}"])
    func notJSON(_ text: String) {
        #expect(read(text) == text)
    }

    @Test("A hundred thousand brackets neither crash nor fill the memory")
    func deep() {
        let readable = ReadableText(Data(String(repeating: "[", count: 100_000).utf8))
        #expect(readable.isCut)
        #expect(readable.text.utf8.count < 100_000 * 64)
        #expect(!ReadableText(Data(String(repeating: "<a>", count: 50_000).utf8)).text.isEmpty)
    }

    // MARK: Everything else

    @Test("Forms and queries show one pair per line")
    func forms() {
        let form = ReadableText(Data("city=S%C3%A3o+Paulo&days=2&flag&data=%7B%22a%22%3A1%7D&odd=%zz&turn=%E2%80%AE".utf8), type: "application/x-www-form-urlencoded")
        #expect(form.text == "city: São Paulo\ndays: 2\nflag\ndata: {\n  \"a\": 1\n}\nodd: %zz\nturn: %E2%80%AE")
        #expect(names(form) == ["city:", "days:", "data:", "\"a\":", "odd:", "turn:"])
        #expect(ReadableText(query: "q=a%26b&x=").text == "q: a&b\nx: ")
    }

    @Test("Event streams lay out what they carry")
    func events() {
        #expect(read("event: start\r\ndata: {\"a\":1}\r\n\r\ndata: [DONE]\r\n", "text/event-stream") == "event: start\ndata: {\n  \"a\": 1\n}\n\ndata: [DONE]\n")
    }

    @Test("Uploads show each part")
    func uploads() {
        let body = Data("--Mark\r\nContent-Disposition: form-data; name=\"info\"\r\n\r\n{\"a\":1}\r\n--Mark\r\nContent-Type: image/png\r\n\r\n".utf8)
            + Data([0x89, 0x50, 0x4E, 0x47, 0, 1, 2]) + Data("\r\n--Mark--\r\n".utf8)
        let readable = ReadableText(body, type: "multipart/form-data; boundary=Mark")
        #expect(readable.text == "Content-Disposition: form-data; name=\"info\"\n\n{\n  \"a\": 1\n}\n\nContent-Type: image/png\n\nA PNG picture, 7 bytes")
        #expect(!readable.isCut)
    }

    @Test("Pages on one line get a line per tag")
    func pages() {
        let page = "<!DOCTYPE html><html><head><meta charset=utf-8><title>Hello there</title><script>if(a){b();c('x;y')}else{d=/[;{]/g}</script></head><body>"
            + "<ul><li>One<li>Two</ul><p class=\"a>b\">Some <b>bold</b> words</p><br></body></html>"
        let readable = ReadableText(Data(page.utf8), type: "text/html")
        #expect(readable.text.contains("\n    <title>Hello there</title>\n"))
        #expect(readable.text.contains("\n    <ul>\n      <li>\n        One\n      <li>\n        Two\n    </ul>\n"))
        #expect(readable.text.contains("<p class=\"a>b\">\n      Some\n      <b>bold</b>\n      words\n    </p>"))
        #expect(readable.text.contains("\n    <script>\n      if(a){\n        b();\n        c('x;y')\n      } else{\n        d=/[;{]/g\n      }\n    </script>\n"))
        #expect(squeezed(readable.text) == squeezed(page))
        let data = ReadableText(Data("<html><script type=\"application/json\">{\"a\":{\"b\":1}}</script><p>\(String(repeating: "word ", count: 30))</p></html>".utf8), type: "text/html")
        #expect(data.text.contains("\n    {\n      \"a\": {\n        \"b\": 1\n      }\n    }\n  </script>"))
        #expect(names(data).contains("\"b\":"))
        #expect(readable.text.hasSuffix("\n  </body>\n</html>"))
    }

    @Test("Scripts and styles on one line get a line per statement")
    func code() {
        let script = "function a(b){for(var i=0;i<9;i++){c(`x;${b?{d:1}:'}'};y`)}var r=/[/;{]+/g,s=\"a;{b\";return function(){return{e:1}}}/* a;b */a({f:function(){g();h()}});try{x()}catch(e){}"
        let readable = read(script, "application/javascript")
        #expect(readable.contains("\n  for(var i=0;i<9;i++){\n    c(`x;${b?{d:1}:'}'};y`)\n  }\n"))
        #expect(readable.contains("var r=/[/;{]+/g,s=\"a;{b\";\n"))
        #expect(squeezed(readable) == squeezed(script))

        let style = ".a{color:red;background:url(//cdn.example/a;b.png)}@media (max-width:9px){.b{margin:0}.c{padding:0;top:0}}" + String(repeating: ".d{left:0}", count: 9)
        #expect(read(style, "text/css").hasPrefix(".a{\n  color:red;\n  background:url(//cdn.example/a;b.png)\n}\n@media (max-width:9px){\n  .b{\n    margin:0\n  }\n  .c{\n    padding:0;\n    top:0\n  }\n}\n.d{\n  left:0\n}\n"))
        #expect(squeezed(read(style, "text/css")) == squeezed(style))
    }

    @Test("What people wrote with lines of its own stays as it is", arguments: ["text/html", "application/javascript", "text/css", "text/plain"])
    func written(_ type: String) {
        let text = "<p>\n   a { b; }\n</p>\n"
        #expect(read(text, type) == text)
    }

    @Test("Text in other alphabets, and a letter cut in half")
    func letters() {
        #expect(ReadableText(Data([0xFF, 0xFE] + "prêt".utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] })).text == "prêt")
        #expect(ReadableText(Data([0x63, 0x61, 0x66, 0xE9]), type: "text/plain; charset=ISO-8859-1").text == "café")
        #expect(ReadableText(Data("snow ❄".utf8.dropLast())).text == "snow ")
        #expect(ReadableText(Data("snow ❄".utf8.dropLast())).bytes == nil)
    }

    @Test("Bytes say what they are")
    func bytes() {
        let picture = ReadableText(Data([0xFF, 0xD8, 0xFF, 0xE0, 0, 1]), type: "image/jpeg")
        #expect(picture.bytes == .init(kind: "A JPEG picture", packing: nil))
        #expect(picture.text.hasPrefix("000000  ff d8 ff e0"))
        #expect(ReadableText(Data([0x28, 0xB5, 0x2F, 0xFD, 0, 1]), type: "application/json", encoding: "zstd").bytes?.packing == "zstd")
    }

    @Test("Property lists are opened")
    func propertyLists() throws {
        let data = try PropertyListSerialization.data(fromPropertyList: ["name": "Ice"], format: .binary, options: 0)
        #expect(ReadableText(data).text.contains("<string>Ice</string>"))
    }

    // MARK: Conversations

    @Test("A conversation shows headers and lays out each body")
    func conversation() {
        let first = "POST /a HTTP/1.1\r\nHost: example.dev\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
        let readable = ReadableText(conversation: Data((first + first).utf8))
        let one = "POST /a HTTP/1.1\nHost: example.dev\nContent-Type: application/json\nContent-Length: 7\n\n{\n  \"a\": 1\n}"
        #expect(readable.text == one + "\n\n" + one)
        #expect(names(readable).first == "Host:")
        // The rest never came.
        let half = ReadableText(conversation: Data(first.dropLast(3).utf8))
        #expect(half.text.hasSuffix("\n\n{\n  \"a\": "))
        #expect(half.isCut)
        #expect(ReadableText(conversation: Data("hello".utf8)).text == "hello")
    }

    // MARK: Packed bodies

    private func deflated(_ data: Data) -> Data {
        var room = [UInt8](repeating: 0, count: data.count + 1_024)
        let count = data.withUnsafeBytes { compression_encode_buffer(&room, room.count, $0.bindMemory(to: UInt8.self).baseAddress!, data.count, nil, COMPRESSION_ZLIB) }
        return Data(room.prefix(count))
    }

    @Test("A body that shrank a lot opens whole, with every wrapping")
    func packed() {
        let body = Data(("[" + Array(repeating: #"{"name":"the same again","value":1}"#, count: 6_000).joined(separator: ",") + "]").utf8)
        let raw = deflated(body)
        #expect(raw.count * 20 < body.count)
        #expect(HTTPStreamParser.decompressIfNeeded(raw, encoding: "deflate") == body)
        #expect(HTTPStreamParser.decompressIfNeeded(Data([0x78, 0x9C]) + raw + Data(count: 4), encoding: "deflate") == body)
        let gzip = Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3]) + raw + Data(count: 8)
        #expect(HTTPStreamParser.decompressIfNeeded(gzip, encoding: "gzip") == body)
        // Cut off on the way: the beginning still opens.
        let half = HTTPStreamParser.decompressIfNeeded(gzip.prefix(gzip.count / 2), encoding: "gzip")
        #expect(half.count > 1_000 && body.starts(with: half))
        // And no more than the limit, whatever a server sends.
        #expect(HTTPStreamParser.decompressIfNeeded(deflated(Data(count: 20_000_000)), encoding: "deflate").count <= 2_200_000)
        // An older recording can still be packed.
        #expect(ReadableText(gzip, type: "application/json", encoding: "gzip").text.hasPrefix("[\n  {\n    \"name\": \"the same again\""))
    }

    @Test("The most Ice keeps of a body is laid out in a blink")
    func speed() {
        let item = #"{"id":1234,"name":"An example","tags":["one","two"],"where":{"lat":44.42,"lon":26.1},"url":"https:\/\/example.dev\/a"},"#
        let json = Data(("[" + String(repeating: item, count: 262_144 / item.utf8.count) + "1]").utf8)
        // What this thread worked, and not how long it waited for its turn among all the other tests.
        let begun = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
        _ = ReadableText(json, type: "application/json")
        let time = Duration.nanoseconds(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - begun)
        print("262 KB of JSON laid out in \(time)")
        // The address sanitizer has one lock for all memory. When every test runs at once, they spend 16 seconds fighting over it.
        let isForMemoryErrors = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "__asan_init") != nil
        #expect(time < .seconds(1) || isForMemoryErrors)
    }
}

@Test func `large numbers can be read, small ones stay as they are`() {
    #expect([0, 999, 1_000, 20_000, 1_234_567].map(PlainWords.number) == ["0", "999", "1,000", "20,000", "1,234,567"])
    #expect(PlainWords.count(1, "packet") == "1 packet")
    #expect(PlainWords.count(20_000, "packet") == "20,000 packets")
}
