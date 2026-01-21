# TRIAL1
MINA
1. Maven Dependencies
Add these to your pom.xml.

XML

<dependencies>
    <dependency>
        <groupId>org.apache.sshd</groupId>
        <artifactId>sshd-core</artifactId>
        <version>2.10.0</version> </dependency>
    <dependency>
        <groupId>org.apache.sshd</groupId>
        <artifactId>sshd-common</artifactId>
        <version>2.10.0</version>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
</dependencies>
2. The SSH Automation Service
I have separated the "Expect" logic (reading streams and waiting for prompts) into a helper class inside the service for clarity.

Java

import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.keyverifier.AcceptAllServerKeyVerifier;
import org.apache.sshd.client.session.ClientSession;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Service
public class MultiHopSshService {

    // Configuration constants
    private static final long DEFAULT_TIMEOUT_MS = 10000;
    private static final long CONNECT_TIMEOUT_MS = 10000;
    
    // Prompts to look for
    private static final String SHELL_PROMPT_REGEX = ".*[$#>].*"; // Generic shell prompts
    private static final String PASSWORD_PROMPT_REGEX = "(?i).*password:.*"; // Case insensitive "password:"
    private static final String ROOT_PROMPT = "#"; 
    
    /**
     * Main entry point to execute the chain
     */
    public Map<String, String> executeDeepChain(
            List<String> ips, 
            List<String> userIds, 
            List<String> passwords,
            String targetNodeIp,
            String targetNodeUser,
            String targetNodePwd,
            String rootPassword,
            String cliAppCommand,
            List<String> cliCommands) throws Exception {

        SshClient client = SshClient.setUpDefaultClient();
        client.start();
        
        // Disable Host Key Checking (Accept all keys)
        client.setServerKeyVerifier(AcceptAllServerKeyVerifier.INSTANCE);

        try {
            // 1. Connect to the FIRST IP (Jump Host 1) at the protocol level
            try (ClientSession session = client.connect(userIds.get(0), ips.get(0), 22)
                    .verify(CONNECT_TIMEOUT_MS).getSession()) {
                
                session.addPasswordIdentity(passwords.get(0));
                session.auth().verify(CONNECT_TIMEOUT_MS);

                // Open a Shell Channel - this is where we will type commands
                try (ChannelShell channel = session.createShellChannel()) {
                    channel.setPtyType("xterm"); 
                    channel.setPtyColumns(1000); // Wide terminal to avoid line wrapping issues
                    channel.open().verify(CONNECT_TIMEOUT_MS);

                    // Setup streams wrapper for "Expect" functionality
                    ShellExpect shell = new ShellExpect(
                        channel.getInvertedOut(), // Read from server
                        channel.getInvertedIn()   // Write to server
                    );

                    // Wait for initial login banner/prompt of IP 1
                    shell.expect(SHELL_PROMPT_REGEX);

                    // 2. Loop through remaining IPs and SSH from the previous node
                    // We start from index 1 because index 0 is already connected
                    for (int i = 1; i < ips.size(); i++) {
                        performSshHop(shell, ips.get(i), userIds.get(i), passwords.get(i));
                    }

                    // 3. Switch to Root on the Last Jump Host
                    performSwitchToRoot(shell, rootPassword);

                    // 4. Connect to the specific "Target Node"
                    // Note: We use -o StrictHostKeyChecking=no to avoid yes/no prompts
                    performSshHop(shell, targetNodeIp, targetNodeUser, targetNodePwd);

                    // 5. Switch to Root on Target Node
                    performSwitchToRoot(shell, rootPassword);

                    // 6. Enter the CLI Application
                    shell.send(cliAppCommand);
                    // Assumption: The CLI app has a prompt. You might need to adjust this regex
                    // if the CLI prompt is unique (e.g., "admin-cli>").
                    shell.expect(SHELL_PROMPT_REGEX); 

                    // 7. Execute Commands and Capture Output
                    Map<String, String> results = new LinkedHashMap<>();
                    
                    for (String cmd : cliCommands) {
                        shell.send(cmd);
                        
                        // Capture text until the prompt appears again
                        String rawOutput = shell.expect(SHELL_PROMPT_REGEX);
                        
                        // Clean up output (remove the command echo and the trailing prompt)
                        String cleanOutput = cleanOutput(rawOutput, cmd);
                        results.put(cmd, cleanOutput);
                    }

                    return results;
                }
            }
        } finally {
            client.stop();
        }
    }

    // --- Helper Methods ---

    private void performSshHop(ShellExpect shell, String ip, String user, String pass) throws IOException {
        // Send ssh command with strict host key checking disabled
        String sshCmd = String.format("ssh -o StrictHostKeyChecking=no %s@%s", user, ip);
        shell.send(sshCmd);

        // We either get a shell prompt (if key auth works) or a password prompt
        String response = shell.expect(PASSWORD_PROMPT_REGEX, SHELL_PROMPT_REGEX);

        if (response.toLowerCase().contains("password:")) {
            shell.send(pass);
            shell.expect(SHELL_PROMPT_REGEX);
        }
    }

    private void performSwitchToRoot(ShellExpect shell, String rootPwd) throws IOException {
        shell.send("su -");
        String response = shell.expect(PASSWORD_PROMPT_REGEX, ROOT_PROMPT);
        
        if (response.toLowerCase().contains("password:")) {
            shell.send(rootPwd);
            shell.expect(ROOT_PROMPT); // Wait for '#'
        }
    }

    private String cleanOutput(String raw, String command) {
        // Simple cleanup: remove the command line itself if echoed, and trim whitespace
        String result = raw.replace(command, "").trim();
        // Remove the prompt at the end if caught
        // (This is heuristic; rigorous parsing depends on exact prompt format)
        return result;
    }

    /**
     * Inner class to handle the "Expect" pattern (Write -> Read until regex match)
     */
    public static class ShellExpect {
        private final InputStream stdout;
        private final OutputStream stdin;
        private final StringBuilder buffer = new StringBuilder();

        public ShellExpect(InputStream stdout, OutputStream stdin) {
            this.stdout = stdout;
            this.stdin = stdin;
        }

        public void send(String command) throws IOException {
            stdin.write((command + "\n").getBytes(StandardCharsets.UTF_8));
            stdin.flush();
        }

        /**
         * Reads the stream until one of the regex patterns matches the buffer.
         * Returns the full text accumulated during this wait.
         */
        public String expect(String... patterns) throws IOException {
            long start = System.currentTimeMillis();
            byte[] buff = new byte[1024];
            
            while (System.currentTimeMillis() - start < 20000) { // 20 sec global timeout
                if (stdout.available() > 0) {
                    int n = stdout.read(buff);
                    if (n == -1) break;
                    
                    String chunk = new String(buff, 0, n, StandardCharsets.UTF_8);
                    buffer.append(chunk);

                    // Check if current buffer matches any pattern
                    // We check the *end* of the buffer usually, or the whole buffer
                    String currentContent = buffer.toString();
                    for (String pattern : patterns) {
                        // We use finding a match anywhere (or specifically at end)
                        // A simple validation is checking if the last line looks like the prompt
                        if (currentContent.matches("(?s).*" + pattern + "\\s*$")) {
                            String result = currentContent;
                            buffer.setLength(0); // Clear buffer for next command
                            return result;
                        }
                    }
                } else {
                    try { Thread.sleep(100); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                }
            }
            throw new IOException("Timeout waiting for pattern: " + String.join(",", patterns) + ". Buffer content: " + buffer);
        }
    }
}
