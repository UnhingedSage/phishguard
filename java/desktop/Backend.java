import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

final class Backend {
    static String run(Path root, String body, Path file, boolean ml) throws Exception {
        Path python = root.resolve(".venv/bin/python");
        if (!Files.isExecutable(python)) throw new IOException("Project virtual environment not found.");
        byte[] input = body.getBytes(StandardCharsets.UTF_8);
        if (input.length > 20*1024*1024 || (file != null && Files.size(file)>20*1024*1024)) throw new IOException("Input exceeds 20 MiB.");
        var command = new ArrayList<>(List.of(python.toString(), "-m", "security.triage"));
        if(file == null) command.add("--text"); else {command.add("--eml"); command.add(file.toAbsolutePath().toString());}
        if(!ml) command.add("--no-ml");
        var builder = new ProcessBuilder(command).directory(root.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.environment().put("PYTHONPATH",root.resolve("python").toString());
        builder.environment().put("PYTHONIOENCODING","utf-8");
        Process process = builder.start();
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var output = pool.submit(() -> {try(var stream=process.getInputStream()){return stream.readNBytes(32*1024*1024+1);}});
            var writer = pool.submit(() -> {try(var stream=process.getOutputStream()){if(file==null)stream.write(input);} return null;});
            try {
                if(!process.waitFor(90,TimeUnit.SECONDS)) throw new IOException("Analysis timed out.");
                byte[] bytes=output.get(5,TimeUnit.SECONDS);
                if(process.exitValue()!=0) throw new IOException("Backend rejected input or failed. Check file and environment.");
                writer.get(5,TimeUnit.SECONDS);
                if(bytes.length>32*1024*1024) throw new IOException("Report exceeds output limit.");
                return new String(bytes,StandardCharsets.UTF_8);
            } finally {process.destroyForcibly();}
        }
    }
}
