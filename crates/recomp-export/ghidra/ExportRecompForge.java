// Exports the current program's analysis as recomp-forge Program JSON (schema 1).
// Usage (headless): -postScript ExportRecompForge.java <output.json>
// @category recomp-forge
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ExportRecompForge extends GhidraScript {

    private static String hex(Address a) {
        return "\"0x" + Long.toHexString(a.getOffset()) + "\"";
    }

    private static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }

    private String edge(String kind, Address target) {
        return target == null ? "{\"kind\":\"" + kind + "\"}"
                : "{\"kind\":\"" + kind + "\",\"target\":" + hex(target) + "}";
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("usage: ExportRecompForge.java <output.json>");
            return;
        }
        Processor proc = currentProgram.getLanguage().getProcessor();
        int bits = currentProgram.getLanguage().getLanguageDescription().getSize();
        String pname = proc.toString();
        String arch;
        if (pname.equals("x86")) arch = bits == 64 ? "x86_64" : "x86";
        else if (pname.equals("AARCH64")) arch = "aarch64";
        else throw new IllegalStateException("unsupported processor " + pname);

        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        BasicBlockModel model = new BasicBlockModel(currentProgram);

        StringBuilder out = new StringBuilder();
        out.append("{\"schema\":1,\"arch\":\"").append(arch).append("\",\"image_base\":")
                .append(hex(currentProgram.getImageBase()))
                .append(",\"producer\":\"ghidra-export ").append(esc(getGhidraVersion())).append("\",\"functions\":[");

        boolean firstFn = true;
        for (Function fn : fm.getFunctions(true)) {
            if (fn.isExternal() || fn.isThunk() && fn.getBody().getNumAddresses() == 0) continue;
            if (!firstFn) out.append(",");
            firstFn = false;
            AddressSetView body = fn.getBody();
            out.append("{\"entry\":").append(hex(fn.getEntryPoint()));
            String name = fn.getName();
            if (!name.startsWith("FUN_")) out.append(",\"name\":\"").append(esc(name)).append("\"");
            out.append(",\"blocks\":[");
            List<String> tables = new ArrayList<>();
            boolean firstBlk = true;
            CodeBlockIterator it = model.getCodeBlocksContaining(body, monitor);
            List<CodeBlock> blocks = new ArrayList<>();
            while (it.hasNext()) blocks.add(it.next());
            blocks.sort(Comparator.comparing(CodeBlock::getMinAddress));
            for (CodeBlock blk : blocks) {
                if (!firstBlk) out.append(",");
                firstBlk = false;
                Address start = blk.getMinAddress();
                Address end = blk.getMaxAddress().add(1);
                List<String> edges = new ArrayList<>();
                InstructionIterator ii = listing.getInstructions(blk, true);
                Instruction last = null;
                while (ii.hasNext()) {
                    Instruction ins = ii.next();
                    last = ins;
                    FlowType ft = ins.getFlowType();
                    if (ft.isCall()) {
                        Address[] flows = ins.getFlows();
                        if (ft.isComputed() || flows.length == 0) {
                            edges.add(edge("indirect_call", null));
                        } else {
                            Function callee = fm.getFunctionAt(flows[0]);
                            boolean nr = callee != null && callee.hasNoReturn();
                            edges.add(edge(nr ? "no_return_call" : "call", flows[0]));
                        }
                    }
                }
                if (last != null) {
                    FlowType ft = last.getFlowType();
                    Address next = last.getFallThrough();
                    Address[] flows = last.getFlows();
                    if (ft.isTerminal()) {
                        edges.add(edge("return", null));
                    } else if (ft.isJump() && ft.isComputed()) {
                        List<Address> targets = new ArrayList<>();
                        Address tableAddr = null;
                        for (Reference r : rm.getReferencesFrom(last.getAddress())) {
                            if (r.getReferenceType() == RefType.COMPUTED_JUMP && r.getToAddress().isMemoryAddress()) {
                                targets.add(r.getToAddress());
                            } else if (r.getReferenceType().isData() && r.getToAddress().isMemoryAddress() && tableAddr == null) {
                                tableAddr = r.getToAddress();
                            }
                        }
                        if (targets.isEmpty()) {
                            edges.add(edge("indirect_jump", null));
                        } else {
                            StringBuilder t = new StringBuilder();
                            t.append("{\"jump\":").append(hex(last.getAddress()));
                            if (tableAddr != null) t.append(",\"table\":").append(hex(tableAddr));
                            t.append(",\"targets\":[");
                            for (int i = 0; i < targets.size(); i++) {
                                if (i > 0) t.append(",");
                                t.append(hex(targets.get(i)));
                                edges.add(edge("jump_table", targets.get(i)));
                            }
                            t.append("]}");
                            tables.add(t.toString());
                        }
                    } else if (ft.isJump() && ft.isConditional()) {
                        if (flows.length > 0) edges.add(edge("cond_taken", flows[0]));
                        if (next != null) edges.add(edge("cond_fallthrough", next));
                    } else if (ft.isJump()) {
                        if (flows.length > 0) {
                            Address t = flows[0];
                            boolean tail = !body.contains(t) && fm.getFunctionAt(t) != null;
                            edges.add(edge(tail ? "tail_call" : "jump", t));
                        }
                    } else if (ft.isCall()) {
                        Function callee = flows.length > 0 ? fm.getFunctionAt(flows[0]) : null;
                        if (!(callee != null && callee.hasNoReturn()) && next != null) edges.add(edge("fallthrough", next));
                    } else if (next != null) {
                        edges.add(edge("fallthrough", next));
                    }
                }
                out.append("{\"start\":").append(hex(start)).append(",\"end\":").append(hex(end)).append(",\"edges\":[");
                out.append(String.join(",", edges)).append("]}");
            }
            out.append("]");
            if (!tables.isEmpty()) out.append(",\"jump_tables\":[").append(String.join(",", tables)).append("]");
            out.append(",\"no_return\":").append(fn.hasNoReturn() ? "true" : "false").append("}");
        }
        out.append("]}\n");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8)) {
            w.write(out.toString());
        }
        println("ExportRecompForge: wrote " + args[0]);
    }
}
