"""Check README diagnostics without rewriting any examples."""
import unittest

from check_example import check_example


class ExampleTests(unittest.TestCase):
    def test_output_order(self):
        source = "fmt.Println(value)\n// one\n// two"
        check_example("main.go", source, "one\ntwo\n")
        for output in ("two\none", "one", ""):
            with self.assertRaisesRegex(SystemExit, "output.txt"):
                check_example("main.go", source, output)

    def test_missing_output(self):
        with self.assertRaisesRegex(SystemExit, "output.txt"):
            check_example("main.go", 'fmt.Println("hello")', "hello")

    def test_fatal_calls(self):
        for call in ("panic(err)", "log.Fatal(err)", 'log.Fatalf("%v", err)', "log.Panicln(err)"):
            with self.assertRaisesRegex(SystemExit, "main.go:2: return"):
                check_example("main.go", "if err != nil {\n\t" + call + "\n}", "")

    def test_call_text_in_comments_and_strings(self):
        check_example("main.go", '// panic(err)\nfmt.Println("log.Fatal")\n// log.Fatal', "log.Fatal")


if __name__ == "__main__":
    unittest.main()
