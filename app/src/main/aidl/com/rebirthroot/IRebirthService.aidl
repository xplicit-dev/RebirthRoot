package com.rebirthroot;

interface IRebirthService {
    void destroy() = 16777114;
    void exit() = 1;
    String getIdentity() = 2;
    String getDiagnostics() = 3;
    boolean writeFile(String path, int offset, in byte[] data, boolean last) = 4;
    boolean startExploit(String exploitPath, String payloadPath, int passes, String method) = 5;
    String getLog() = 6;
    boolean isRunning() = 7;
    int getExitCode() = 8;
    String readMarker(String path) = 9;
    boolean ping() = 10;
    boolean rebootDevice() = 11;
    boolean isKernelSuLoaded() = 12;
    String runSuCommand(String command) = 13;
    boolean isPwnStageAlive() = 14;
    float getLoad1() = 15;
    String runShellCommand(String command) = 16;
    int getPwnPid() = 17;
}
