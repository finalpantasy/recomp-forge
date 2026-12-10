// Applies a recomp-forge names.json to the current program: function names, labels, vtable labels,
// class labels and struct data types, all with source tag USER_DEFINED.
// Names the user already set (a USER_DEFINED symbol with another name) are kept unless --force.
// Usage (headless): -postScript ApplyRecompForge.java <names.json> [--force] [--no-create]
//   --no-create  do not create functions at addresses that have none (rename existing ones only)
// @category recomp-forge
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import java.io.FileReader;
import java.io.Reader;
import java.util.*;

public class ApplyRecompForge extends GhidraScript {

    private int applied, unchanged, skippedUser, skippedInvalid, errors;
    private int typesCreated, typesKept, fieldsApplied;
    private final Map<String, Integer> byKind = new TreeMap<>();

    private static String str(JsonObject o, String k) {
        JsonElement e = o.get(k);
        return e == null || e.isJsonNull() ? null : e.getAsString();
    }

    private static long num(JsonObject o, String k, long dflt) {
        JsonElement e = o.get(k);
        return e == null || e.isJsonNull() ? dflt : e.getAsLong();
    }

    private static long parseAddr(String s) {
        String t = s.trim();
        if (t.startsWith("0x") || t.startsWith("0X")) return Long.parseUnsignedLong(t.substring(2), 16);
        return Long.parseUnsignedLong(t);
    }

    @Override
    public void run() throws Exception {
        long t0 = System.nanoTime();
        String path = null;
        boolean force = false, create = true;
        for (String a : getScriptArgs()) {
            if (a.equals("--force")) force = true;
            else if (a.equals("--no-create")) create = false;
            else path = a;
        }
        if (path == null) {
            printerr("usage: ApplyRecompForge.java <names.json> [--force] [--no-create]");
            return;
        }
        JsonObject root;
        try (Reader r = new FileReader(path)) {
            root = JsonParser.parseReader(r).getAsJsonObject();
        }
        JsonArray names = root.getAsJsonArray("names");
        int conflicts = root.has("conflicts") ? root.getAsJsonArray("conflicts").size() : 0;

        Map<String, List<JsonObject>> structs = new TreeMap<>();
        for (JsonElement el : names) {
            JsonObject n = el.getAsJsonObject();
            String kind = str(n, "kind");
            if (kind == null) continue;
            if (kind.equals("struct-field")) {
                String sn = str(n, "struct_name");
                if (sn != null) structs.computeIfAbsent(sn, k -> new ArrayList<>()).add(n);
                continue;
            }
            try {
                applyName(n, kind, force, create);
            } catch (Exception ex) {
                errors++;
                printerr("error at " + str(n, "addr") + ": " + ex);
            }
        }
        for (Map.Entry<String, List<JsonObject>> s : structs.entrySet()) {
            try {
                applyStruct(s.getKey(), s.getValue(), force);
            } catch (Exception ex) {
                errors++;
                printerr("error in struct " + s.getKey() + ": " + ex);
            }
        }
        long ms = (System.nanoTime() - t0) / 1000000;
        println("ApplyRecompForge: applied=" + applied + " unchanged=" + unchanged
                + " skipped_user=" + skippedUser + " skipped_invalid=" + skippedInvalid + " errors=" + errors
                + " conflicts_in_input=" + conflicts + " types_created=" + typesCreated + " types_kept=" + typesKept
                + " struct_fields=" + fieldsApplied + " by_kind=" + byKind + " force=" + force + " ms=" + ms);
    }

    private boolean userNamed(Symbol s, String name) {
        return s != null && s.getSource() == SourceType.USER_DEFINED && !s.getName().equals(name);
    }

    private void applyName(JsonObject n, String kind, boolean force, boolean create) throws Exception {
        String name = str(n, "name");
        if (name != null) name = name.trim().replaceAll("\\s+", "_");
        String as = str(n, "addr");
        if (name == null || as == null || name.isEmpty()) {
            skippedInvalid++;
            return;
        }
        Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(parseAddr(as));
        MemoryBlock blk = currentProgram.getMemory().getBlock(addr);
        if (blk == null) {
            skippedInvalid++;
            return;
        }
        SymbolTable st = currentProgram.getSymbolTable();
        if (kind.equals("function")) {
            if (!blk.isExecute()) {
                skippedInvalid++;
                return;
            }
            Function f = getFunctionAt(addr);
            if (f == null) {
                if (!create) {
                    skippedInvalid++;
                    return;
                }
                Symbol prior = st.getPrimarySymbol(addr);
                if (!force && userNamed(prior, name)) {
                    skippedUser++;
                    return;
                }
                f = createFunction(addr, name);
                if (f == null) {
                    skippedInvalid++;
                    return;
                }
                f.setName(name, SourceType.USER_DEFINED);
                done(kind);
                return;
            }
            Symbol sym = f.getSymbol();
            if (sym.getName().equals(name) && sym.getSource() == SourceType.USER_DEFINED) {
                unchanged++;
                return;
            }
            if (!force && userNamed(sym, name)) {
                skippedUser++;
                return;
            }
            f.setName(name, SourceType.USER_DEFINED);
            done(kind);
            return;
        }
        // label, vtable, class: a label at the address
        Symbol prim = st.getPrimarySymbol(addr);
        if (prim != null && prim.getName().equals(name) && prim.getSource() == SourceType.USER_DEFINED) {
            unchanged++;
            return;
        }
        if (!force && userNamed(prim, name)) {
            skippedUser++;
            return;
        }
        Symbol s = st.createLabel(addr, name, SourceType.USER_DEFINED);
        if (s != null && !s.isPrimary()) s.setPrimary();
        done(kind);
    }

    private void done(String kind) {
        applied++;
        byKind.merge(kind, 1, Integer::sum);
    }

    private DataType fieldType(String fieldKind, int width) {
        boolean ptr = fieldKind != null && (fieldKind.equals("name") || fieldKind.equals("str")
                || fieldKind.equals("code") || fieldKind.equals("data"));
        if (ptr && width == 8) return new Pointer64DataType();
        if (ptr && width == 4) return new Pointer32DataType();
        switch (width) {
            case 1: return new Undefined1DataType();
            case 2: return new Undefined2DataType();
            case 4: return new Undefined4DataType();
            case 8: return new Undefined8DataType();
            default: return null;
        }
    }

    private void applyStruct(String name, List<JsonObject> fields, boolean force) throws Exception {
        name = name.replaceAll("\\s+", "_");
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        CategoryPath cat = new CategoryPath("/recomp-forge");
        DataType existing = dtm.getDataType(cat, name);
        if (existing != null && !force) {
            typesKept++;
            return;
        }
        long size = 0;
        for (JsonObject f : fields) size = Math.max(size, num(f, "struct_size", 0));
        fields.sort(Comparator.comparingLong(f -> num(f, "offset", 0)));
        StructureDataType sdt = new StructureDataType(cat, name, (int) size, dtm);
        int n = 0;
        for (JsonObject f : fields) {
            int off = (int) num(f, "offset", 0);
            int width = (int) num(f, "width", 0);
            DataType dt = fieldType(str(f, "field_kind"), width);
            if (dt == null || off + width > size) continue;
            sdt.replaceAtOffset(off, dt, width, str(f, "name"), "recomp-forge " + str(f, "source"));
            n++;
        }
        dtm.addDataType(sdt, force ? DataTypeConflictHandler.REPLACE_HANDLER : DataTypeConflictHandler.KEEP_HANDLER);
        typesCreated++;
        fieldsApplied += n;
    }
}
