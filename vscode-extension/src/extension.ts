import * as vscode from 'vscode';
import * as cp from 'child_process';
import * as path from 'path';
import * as fs from 'fs';

// ── Types matching SentinelX --json output ────────────────────────────────────

interface Finding {
    file: string;
    line: number;
    function: string;
    buffer: string;
    kind: string;
    severity: 'CRITICAL' | 'HIGH' | 'WARNING' | 'INFO';
    message: string;
}

interface AnalysisReport {
    files_analyzed: number;
    issues_found: boolean;
    findings: Finding[];
}

// ── Module-level singletons ───────────────────────────────────────────────────

let diagnostics: vscode.DiagnosticCollection;
let statusBar: vscode.StatusBarItem;
let output: vscode.OutputChannel;

// ── Activation / Deactivation ─────────────────────────────────────────────────

export function activate(context: vscode.ExtensionContext): void {
    diagnostics = vscode.languages.createDiagnosticCollection('sentinelx');
    statusBar   = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    output      = vscode.window.createOutputChannel('SentinelX');

    statusBar.command = 'sentinelx.analyzeFile';
    statusBar.tooltip = 'Click to analyze current file';

    context.subscriptions.push(
        diagnostics,
        statusBar,
        output,

        vscode.commands.registerCommand('sentinelx.analyzeFile',      cmdAnalyzeFile),
        vscode.commands.registerCommand('sentinelx.analyzeWorkspace', cmdAnalyzeWorkspace),
        vscode.commands.registerCommand('sentinelx.clearDiagnostics', cmdClear),

        vscode.workspace.onDidSaveTextDocument(onSave),
    );

    setStatusBar('idle');
    statusBar.show();
}

export function deactivate(): void {
    diagnostics.clear();
}

// ── Commands ──────────────────────────────────────────────────────────────────

async function cmdAnalyzeFile(): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        vscode.window.showWarningMessage('SentinelX: No active file.');
        return;
    }
    if (!isSourceFile(editor.document.fileName)) {
        vscode.window.showWarningMessage('SentinelX: Not a C/C++ file.');
        return;
    }
    await runAnalysis([editor.document.fileName]);
}

async function cmdAnalyzeWorkspace(): Promise<void> {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders?.length) {
        vscode.window.showWarningMessage('SentinelX: No workspace folder open.');
        return;
    }
    await runAnalysis(folders.map(f => f.uri.fsPath));
}

function cmdClear(): void {
    diagnostics.clear();
    setStatusBar('idle');
    output.appendLine('[SentinelX] Diagnostics cleared.');
}

// ── Auto-analyze on save ──────────────────────────────────────────────────────

function onSave(doc: vscode.TextDocument): void {
    const cfg = config();
    if (!cfg.analyzeOnSave || !isSourceFile(doc.fileName)) {
        return;
    }
    const paths = cfg.analyzeWholeWorkspaceOnSave
        ? (vscode.workspace.workspaceFolders ?? []).map(f => f.uri.fsPath)
        : [doc.fileName];
    runAnalysis(paths);
}

// ── Core analysis runner ──────────────────────────────────────────────────────

async function runAnalysis(sourcePaths: string[]): Promise<void> {
    const bin = resolveBinary();
    if (!bin) {
        vscode.window.showErrorMessage(
            'SentinelX binary not found. ' +
            'Set "sentinelx.binaryPath" in VS Code settings, ' +
            'or build the project so that build/SentinelX exists.'
        );
        return;
    }

    setStatusBar('running');
    output.appendLine(`\n[SentinelX] Analyzing: ${sourcePaths.join(', ')}`);
    output.appendLine(`[SentinelX] Binary: ${bin}`);

    const args = ['--json'];
    for (const p of sourcePaths) {
        args.push('--source', p);
    }
    if (config().verbose) {
        args.push('--verbose');
    }

    try {
        const report = await exec(bin, args);
        applyDiagnostics(report);
        setStatusBar('done', report);

        const msg = report.issues_found
            ? `SentinelX found ${report.findings.length} issue(s) in ${report.files_analyzed} file(s).`
            : `SentinelX: No issues found (${report.files_analyzed} file(s) analyzed).`;
        output.appendLine(`[SentinelX] ${msg}`);

        if (report.issues_found) {
            vscode.window.showWarningMessage(msg, 'Show Output').then(sel => {
                if (sel) { output.show(); }
            });
        }
    } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        output.appendLine(`[SentinelX] Error: ${msg}`);
        output.show();
        vscode.window.showErrorMessage(`SentinelX failed: ${msg}`);
        setStatusBar('idle');
    }
}

// ── Subprocess execution ──────────────────────────────────────────────────────

function exec(bin: string, args: string[]): Promise<AnalysisReport> {
    return new Promise((resolve, reject) => {
        let stdout = '';
        let stderr = '';

        const proc = cp.spawn(bin, args);
        proc.stdout.on('data', (d: Buffer) => { stdout += d.toString(); });
        proc.stderr.on('data', (d: Buffer) => { stderr += d.toString(); });

        proc.on('error', (err) => reject(new Error(`Failed to start: ${err.message}`)));

        proc.on('close', (code) => {
            if (stderr.trim()) {
                output.appendLine(`[SentinelX] stderr: ${stderr.trim()}`);
            }
            if (!stdout && code !== 0) {
                reject(new Error(stderr.trim() || `Exited with code ${code}`));
                return;
            }
            try {
                resolve(JSON.parse(stdout) as AnalysisReport);
            } catch {
                reject(new Error('Failed to parse SentinelX JSON output.'));
            }
        });
    });
}

// ── Diagnostics ───────────────────────────────────────────────────────────────

function applyDiagnostics(report: AnalysisReport): void {
    diagnostics.clear();

    const threshold = severityRank(config().severityThreshold);
    const byFile = new Map<string, vscode.Diagnostic[]>();

    for (const f of report.findings) {
        if (!f.file || severityRank(f.severity) < threshold) {
            continue;
        }

        const line  = Math.max(0, (f.line || 1) - 1);
        const range = new vscode.Range(line, 0, line, Number.MAX_SAFE_INTEGER);
        const diag  = new vscode.Diagnostic(range, `[${f.kind}] ${f.message}`, mapSeverity(f.severity));
        diag.source = 'SentinelX';
        diag.code   = f.kind;

        if (!byFile.has(f.file)) { byFile.set(f.file, []); }
        byFile.get(f.file)!.push(diag);
    }

    for (const [file, diags] of byFile) {
        diagnostics.set(vscode.Uri.file(file), diags);
    }
}

function mapSeverity(sev: string): vscode.DiagnosticSeverity {
    switch (sev) {
        case 'CRITICAL':
        case 'HIGH':    return vscode.DiagnosticSeverity.Error;
        case 'WARNING': return vscode.DiagnosticSeverity.Warning;
        default:        return vscode.DiagnosticSeverity.Information;
    }
}

function severityRank(sev: string): number {
    return { INFO: 0, WARNING: 1, HIGH: 2, CRITICAL: 3 }[sev] ?? 0;
}

// ── Status bar ────────────────────────────────────────────────────────────────

function setStatusBar(state: 'idle' | 'running' | 'done', report?: AnalysisReport): void {
    statusBar.backgroundColor = undefined;

    if (state === 'running') {
        statusBar.text    = '$(sync~spin) SentinelX';
        statusBar.tooltip = 'Analysis in progress…';
        return;
    }

    if (state === 'idle' || !report?.issues_found) {
        statusBar.text    = '$(shield) SentinelX';
        statusBar.tooltip = state === 'done' ? 'No issues found' : 'Click to analyze';
        return;
    }

    const c = { CRITICAL: 0, HIGH: 0, WARNING: 0, INFO: 0 };
    for (const f of report.findings) { c[f.severity]++; }

    const parts: string[] = [];
    if (c.CRITICAL) { parts.push(`${c.CRITICAL} critical`); }
    if (c.HIGH)     { parts.push(`${c.HIGH} high`); }
    if (c.WARNING)  { parts.push(`${c.WARNING} warn`); }

    statusBar.text    = `$(warning) SentinelX: ${parts.join('  ')}`;
    statusBar.tooltip = `CRITICAL:${c.CRITICAL}  HIGH:${c.HIGH}  WARNING:${c.WARNING}  INFO:${c.INFO}`;
    statusBar.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function config() {
    const cfg = vscode.workspace.getConfiguration('sentinelx');
    return {
        binaryPath:                   cfg.get<string>('binaryPath', ''),
        analyzeOnSave:                cfg.get<boolean>('analyzeOnSave', true),
        analyzeWholeWorkspaceOnSave:  cfg.get<boolean>('analyzeWholeWorkspaceOnSave', false),
        severityThreshold:            cfg.get<string>('severityThreshold', 'WARNING'),
        verbose:                      cfg.get<boolean>('verbose', false),
    };
}

function resolveBinary(): string | undefined {
    const explicit = config().binaryPath;
    if (explicit && isExecutableFile(explicit)) { return explicit; }
    if (explicit) { return explicit; } // let spawn produce the real error

    // Collect search roots: workspace folders + active document's directory
    const roots: string[] = (vscode.workspace.workspaceFolders ?? []).map(f => f.uri.fsPath);
    const activeFile = vscode.window.activeTextEditor?.document.uri.fsPath;
    if (activeFile) {
        // Walk from the file's directory up to the fs root
        let dir = path.dirname(activeFile);
        while (true) {
            roots.push(dir);
            const parent = path.dirname(dir);
            if (parent === dir) { break; }
            dir = parent;
        }
    }

    const candidates = roots.flatMap(r => [
        path.join(r, 'build', 'SentinelX'),
        path.join(r, 'SentinelX'),
    ]);

    return candidates.find(isExecutableFile);
}

function isExecutableFile(p: string): boolean {
    try {
        const stat = fs.statSync(p);
        return stat.isFile();
    } catch {
        return false;
    }
}

function isSourceFile(fileName: string): boolean {
    return /\.(c|cc|cpp|cxx|h|hpp|hh)$/i.test(fileName);
}
