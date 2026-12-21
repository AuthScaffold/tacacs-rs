"""Test reference generation without downloading the IETF modules."""

import io
import tempfile
import unittest

from pyang import context, repository
from plugins.yang2myst import emit_node


class YangReferenceTests(unittest.TestCase):
    def test_grouping_refinements_and_typedefs_use_effective_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx = context.Context(repository.FileRepository(directory))
            module = ctx.add_module("example.yang", """
                module example {
                    namespace "urn:example";
                    prefix ex;
                    typedef strategy {
                        type enumeration { enum first { description "Use first."; } }
                    }
                    grouping limits {
                        leaf size {
                            type uint32 { range "1..max"; }
                            default 16;
                            units bytes;
                            description "Body limit cannot exceed packet-size.";
                            reference "example:policy/packet-size";
                        }
                    }
                    container policy {
                        description "Policy for
                                     local requests.

                                     A second paragraph.";
                        container login {
                            description "Login.";
                            uses limits { refine size { default 4; } }
                        }
                        container commands { description "Commands."; uses limits; }
                        leaf packet-size { type uint32; description "Packet limit."; }
                        leaf selection { type strategy; description "Selection."; }
                    }
                }
            """)
            ctx.validate()
            self.assertEqual(ctx.errors, [])
            output = io.StringIO()
            emit_node(module.i_children[0], "example:policy", output)

        entries = output.getvalue().split("```{yang} ")[1:]
        nodes = dict(entry.split("\n", 1) for entry in entries)
        self.assertIn("```\n\nPolicy for local requests.\n\nA second paragraph.", nodes["example:policy"])
        self.assertIn("**Default:** `4`", nodes["example:policy/login/size"])
        self.assertIn("**Default:** `16`", nodes["example:policy/commands/size"])
        self.assertIn("**Range:** `1..max`", nodes["example:policy/login/size"])
        for operation in ("login", "commands"):
            self.assertIn("cannot exceed {yang}`packet-size <example:policy/packet-size>`.",
                          nodes[f"example:policy/{operation}/size"])
        self.assertIn("`first`: Use first.", nodes["example:policy/selection"])
