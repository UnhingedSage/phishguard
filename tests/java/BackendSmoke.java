import java.nio.file.*;
import java.io.IOException;
import com.google.gson.*;
public class BackendSmoke {
    static void check(boolean condition, String label) {
        if (!condition) throw new AssertionError(label);
        System.out.println("PASS: " + label);
    }
    public static void main(String[] args) throws Exception {
        Path root=Path.of(args[0]).toAbsolutePath();
        var report=JsonParser.parseString(Backend.run(root,"https://192.0.2.1/",null,false)).getAsJsonObject();
        check(report.get("assessment").getAsString().equals("REVIEW_REQUIRED"),"text assessment");
        check(report.getAsJsonObject("content_analysis").get("status").getAsString().equals("disabled"),"ML disabled");
        Path file=Files.createTempFile("sample email ",".eml");
        try {
            Files.writeString(file,"From: notice@example.com\nSubject: Test\n\nNotification");
            report=JsonParser.parseString(Backend.run(root,"",file,false)).getAsJsonObject();
            check(report.get("format").getAsString().equals("eml"),"EML path with spaces");
            Files.delete(file);
            boolean rejected=false;
            try { Backend.run(root,"",file,false); } catch(IOException e) { rejected=true; }
            check(rejected,"missing file rejected");
        } finally { Files.deleteIfExists(file); }
        boolean rejected=false;
        try { Backend.run(root,"",null,false); } catch(IOException e) { rejected=true; }
        check(rejected,"empty input rejected");
    }
}
