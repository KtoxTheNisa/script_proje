import { exec } from "child_process";

export function lookupDns(domainParam: string, cb: (out: string) => void): void {
    const cmd = "nslookup " + domainParam;
    exec(cmd, (_err, stdout) => {
        cb(stdout);
    });
}
