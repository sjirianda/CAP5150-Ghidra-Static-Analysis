// ExportStaticEvidence.java
// GhidraScript: run from Script Manager or with analyzeHeadless -postScript.
// Static metadata only; no sample execution and no automatic behavior assertions.
// Usage: -postScript ExportStaticEvidence.java <absolute-output-directory>
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

public class ExportStaticEvidence extends GhidraScript {
    private static final Set<String> APIS = new HashSet<>(Arrays.asList(
        "findfirstfilea", "findnextfilea", "copyfilea", "createprocessa",
        "connect", "send", "recv", "createmutexa", "createfilemappinga",
        "mapviewoffile", "socket", "createfilea", "loadlibrarya"
    ));

    private String clean(String text) {
        if (text == null) return "";
        return text.replace("\r", " ").replace("\n", " ");
    }
    private String csv(String text) {
        return "\"" + clean(text).replace("\"", "\"\"") + "\"";
    }
    private String addr(Address value) { return value == null ? "" : "0x" + value.toString(); }
    private String owner(Address a) {
        Function fn = a == null ? null : currentProgram.getFunctionManager().getFunctionContaining(a);
        return fn == null ? "" : fn.getName();
    }
    private String ownerEntry(Address a) {
        Function fn = a == null ? null : currentProgram.getFunctionManager().getFunctionContaining(a);
        return fn == null ? "" : addr(fn.getEntryPoint());
    }
    private String normalize(String name) {
        return name.toLowerCase().replaceFirst("^__imp_", "").replaceFirst("^_", "")
                   .replaceFirst("@\\d+$", "");
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File dir;
        if (args.length < 1) {
            if (isRunningHeadless()) {
                throw new IllegalArgumentException("Required argument: absolute output directory");
            }
            dir = askDirectory("Select a folder for exported CSV files", "Export");
        } else {
            dir = new File(args[0]);
        }
        if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("Cannot create output directory");
        if (!dir.isDirectory()) throw new IllegalArgumentException("Not a directory: " + dir);
        String prefix = currentProgram.getName().replaceAll("[^A-Za-z0-9._-]", "_");
        ReferenceManager refs = currentProgram.getReferenceManager();
        int apiCount = 0;
        int stringCount = 0;
        File apisOut = new File(dir, prefix + "_api_references.csv");
        File stringsOut = new File(dir, prefix + "_strings.csv");
        try (PrintWriter out = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(apisOut), StandardCharsets.UTF_8))) {
            out.println("program,api,symbol_name,namespace,symbol_address,reference_from,reference_type,caller,caller_entry,evidence_level");
            SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(false);
            while (symbols.hasNext() && !monitor.isCancelled()) {
                Symbol symbol = symbols.next();
                String normalized = normalize(symbol.getName());
                if (!APIS.contains(normalized)) continue;
                ReferenceIterator incoming = refs.getReferencesTo(symbol.getAddress());
                boolean found = false;
                while (incoming.hasNext() && !monitor.isCancelled()) {
                    Reference ref = incoming.next();
                    Address from = ref.getFromAddress();
                    out.println(String.join(",",
                        csv(currentProgram.getName()), csv(normalized), csv(symbol.getName()),
                        csv(symbol.getParentNamespace().getName()), csv(addr(symbol.getAddress())),
                        csv(addr(from)), csv(ref.getReferenceType().toString()),
                        csv(owner(from)), csv(ownerEntry(from)), csv("REFERENCE_ONLY")));
                    found = true;
                    apiCount++;
                }
                if (!found) {
                    out.println(String.join(",", csv(currentProgram.getName()), csv(normalized),
                        csv(symbol.getName()), csv(symbol.getParentNamespace().getName()),
                        csv(addr(symbol.getAddress())), csv(""), csv(""), csv(""), csv(""),
                        csv("IMPORT_OR_SYMBOL_ONLY")));
                    apiCount++;
                }
            }
        }
        // Export Ghidra-defined string data only. These are observations, not IOC verdicts.
        Listing listing = currentProgram.getListing();
        try (PrintWriter out = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(stringsOut), StandardCharsets.UTF_8))) {
            out.println("program,string_address,string_value,reference_from,caller,caller_entry,evidence_level");
            DataIterator iterator = listing.getDefinedData(true);
            while (iterator.hasNext() && !monitor.isCancelled()) {
                Data data = iterator.next();
                Object value = data.getValue();
                if (!(value instanceof String)) continue;
                String stringValue = (String) value;
                ReferenceIterator incoming = refs.getReferencesTo(data.getAddress());
                boolean found = false;
                while (incoming.hasNext() && !monitor.isCancelled()) {
                    Reference ref = incoming.next();
                    Address from = ref.getFromAddress();
                    out.println(String.join(",", csv(currentProgram.getName()),
                        csv(addr(data.getAddress())), csv(stringValue), csv(addr(from)),
                        csv(owner(from)), csv(ownerEntry(from)), csv("REFERENCE_ONLY")));
                    found = true;
                    stringCount++;
                }
                if (!found) {
                    out.println(String.join(",", csv(currentProgram.getName()),
                        csv(addr(data.getAddress())), csv(stringValue), csv(""),
                        csv(""), csv(""), csv("STRING_ONLY")));
                    stringCount++;
                }
            }
        }
        println("Exported " + apiCount + " API symbol/reference rows and " + stringCount +
            " defined-string rows for " + currentProgram.getName() + " to " + dir.getAbsolutePath());
        println("References are NOT decompiler-proven arguments. Verify call sites and parameters manually.");
    }
}
