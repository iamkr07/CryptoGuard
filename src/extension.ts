import * as vscode from 'vscode';
import { promises as fs } from 'fs';
import path from 'path';
import {
	AuditAlreadyRunningError,
	AuditCancelledError,
	type AuditFindingReport,
	type EngineAuditReport,
	WorkspaceAuditRunner,
	WorkspaceSelectionRequiredError,
	WorkspaceUnavailableError,
	formatAuditReport,
	resolveWorkspaceFolder,
	resolveWorkspacePath,
	resolveFindingSourcePath,
} from './audit';

const AUDIT_COMMAND = 'cryptoguard.auditWorkspace';
const NAVIGATE_COMMAND = 'cryptoguard.navigateToFinding';
const FILTER_COMMAND = 'cryptoguard.filterFindingsBySeverity';
let activeRunner: WorkspaceAuditRunner | undefined;
let commandRunning = false;
let activeAuditRoot: string | undefined;
let lastReport: EngineAuditReport | undefined;
let lastWorkspaceRoot: string | undefined;

function messageOf(error: unknown): string {
	return error instanceof Error ? error.message : 'Unexpected CryptoGuard error.';
}

async function selectWorkspaceFolder(): Promise<vscode.WorkspaceFolder | undefined> {
	const folders = vscode.workspace.workspaceFolders;
	const activeFolder = vscode.window.activeTextEditor
		? vscode.workspace.getWorkspaceFolder(
			vscode.window.activeTextEditor.document.uri
		)
		: undefined;

	try {
		return resolveWorkspaceFolder(folders, activeFolder);
	} catch (error) {
		if (!(error instanceof WorkspaceSelectionRequiredError)) {
			throw error;
		}

		const selected = await vscode.window.showQuickPick(
			(folders ?? []).map(folder => ({
				label: folder.name,
				description: folder.uri.fsPath,
				folder,
			})),
			{ placeHolder: 'Select the workspace folder to audit' }
		);
		return selected?.folder;
	}
}

export function activate(context: vscode.ExtensionContext): void {
	const output = vscode.window.createOutputChannel('CryptoGuard');
	const runner = new WorkspaceAuditRunner(context.extensionPath);
	activeRunner = runner;

	const auditCommand = vscode.commands.registerCommand(
		AUDIT_COMMAND,
		async () => {
			if (commandRunning) {
				const message = 'A CryptoGuard workspace audit is already running.';
				output.appendLine(message);
				vscode.window.showWarningMessage(message);
				return;
			}
			commandRunning = true;

			try {
				const folder = await selectWorkspaceFolder();
				if (!folder) {
					output.appendLine('No workspace selected; audit was not started.');
					output.show(true);
					return;
				}

				const workspaceRoot = resolveWorkspacePath(folder);
				if (!vscode.workspace.workspaceFolders?.includes(folder)) {
					throw new Error('The selected workspace folder is no longer available.');
				}
				const configuredPython = vscode.workspace
					.getConfiguration('cryptoguard')
					.get<string>('pythonPath', '')
					.trim();
				runner.setPythonPath(configuredPython || undefined);

				lastReport = undefined;
				activeAuditRoot = undefined;
				lastWorkspaceRoot = undefined;
				output.clear();
				output.appendLine('Starting static workspace audit...');
				output.appendLine(`Workspace: ${workspaceRoot}`);
				output.show(true);
				lastWorkspaceRoot = workspaceRoot;
				const result = await vscode.window.withProgress(
					{
						location: vscode.ProgressLocation.Notification,
						title: 'CryptoGuard workspace audit',
						cancellable: true,
					},
					async (progress, token) => {
						const cancellation = token.onCancellationRequested(() => runner.terminate());
						try {
							if (token.isCancellationRequested) {
								runner.terminate();
								throw new AuditCancelledError();
							}
							if (!vscode.workspace.workspaceFolders?.includes(folder)) {
								throw new WorkspaceUnavailableError(
									'The selected workspace folder was removed before the audit started.'
								);
							}
							activeAuditRoot = workspaceRoot;
							return await runner.run(
								workspaceRoot,
								message => progress.report({ message })
							);
						} finally {
							cancellation.dispose();
						}
					}
				);
				lastReport = result;
				lastWorkspaceRoot = workspaceRoot;
				output.appendLine(formatAuditReport(result));

				if (result.finding_count === 0) {
					vscode.window.showInformationMessage(
						'CryptoGuard reported no static findings. Dynamic execution was not requested; this is not proof of security.'
					);
				} else {
					vscode.window.showWarningMessage(
						`CryptoGuard found ${result.finding_count} static finding(s). See the CryptoGuard Output channel.`
					);
				}
			} catch (error) {
				const message = messageOf(error);
				lastReport = undefined;
				lastWorkspaceRoot = undefined;
				if (error instanceof AuditCancelledError) {
					output.appendLine('Audit cancelled before completion. No complete result is available.');
					vscode.window.showInformationMessage('CryptoGuard workspace audit cancelled.');
				} else {
					output.appendLine(`Audit failed: ${message}`);
				}
				if (error instanceof AuditAlreadyRunningError) {
					vscode.window.showWarningMessage(message);
				} else if (!(error instanceof AuditCancelledError)) {
					vscode.window.showErrorMessage(message);
				}
			} finally {
				activeAuditRoot = undefined;
				commandRunning = false;
			}
		}
	);

	const navigateCommand = vscode.commands.registerCommand(
		NAVIGATE_COMMAND,
		async () => navigateToFinding(output)
	);

	const filterCommand = vscode.commands.registerCommand(
		FILTER_COMMAND,
		async () => {
			if (!lastReport) {
				vscode.window.showInformationMessage('Run a completed CryptoGuard audit before filtering findings.');
				return;
			}
			const counts = lastReport.static_analysis.findings_by_severity;
			const options = [
				{ label: 'All severities', severity: undefined as string | undefined },
				...Object.entries(counts).sort(([left], [right]) => left.localeCompare(right))
					.map(([severity, count]) => ({
						label: `${severity} (${count})`,
						severity,
					})),
			];
			const selected = await vscode.window.showQuickPick(options, {
				placeHolder: 'Filter static findings by severity',
			});
			if (!selected || !lastReport) {
				return;
			}
			output.clear();
			output.appendLine(
				selected.severity === undefined
					? formatAuditReport(lastReport)
					: formatAuditReport(lastReport, selected.severity)
			);
			output.show(true);
		}
	);

	const workspaceFolderListener = vscode.workspace.onDidChangeWorkspaceFolders(event => {
		const activeRoot = activeAuditRoot;
		if (!commandRunning || !activeRoot) {
			return;
		}
		if (event.removed.some(folder => path.resolve(folder.uri.fsPath) === activeRoot)) {
			output.appendLine('The audited workspace folder was removed; cancelling the incomplete audit.');
			runner.terminate();
		}
	});

	context.subscriptions.push(
		output,
		auditCommand,
		navigateCommand,
		filterCommand,
		workspaceFolderListener,
		{ dispose: () => runner.terminate() }
	);
}

export function deactivate(): void {
	activeRunner?.terminate();
	activeRunner = undefined;
	commandRunning = false;
	lastReport = undefined;
	lastWorkspaceRoot = undefined;
}

async function navigateToFinding(output: vscode.OutputChannel): Promise<void> {
	if (!lastReport || !lastWorkspaceRoot) {
		vscode.window.showInformationMessage('Run a completed CryptoGuard audit before navigating to findings.');
		return;
	}
	const choices = lastReport.static_analysis.findings.map((finding, index) => ({
		label: `[${(finding.severity ?? 'UNKNOWN').toUpperCase()}] ${finding.rule_id ?? 'N/A'} ${finding.title}`,
		description: finding.file_path
			? `${finding.file_path}:${finding.line ?? '?'}`
			: 'Source location unavailable',
		finding,
		index,
	}));
	const selected = await vscode.window.showQuickPick(choices, {
		placeHolder: 'Select an audit finding to open its source location',
		matchOnDescription: true,
	});
	if (!selected) {
		return;
	}
	await openFindingSource(output, lastWorkspaceRoot, selected.finding);
}

async function openFindingSource(
	output: vscode.OutputChannel,
	workspaceRoot: string,
	finding: AuditFindingReport
): Promise<void> {
	if (!finding.file_path || finding.line === null) {
		const message = `No source location is available for ${finding.rule_id ?? 'this finding'}.`;
		output.appendLine(message);
		vscode.window.showWarningMessage(message);
		return;
	}
	const resolved = resolveFindingSourcePath(workspaceRoot, finding.file_path);
	if (!resolved) {
		const message = `Finding location is outside the audited workspace: ${finding.file_path}`;
		output.appendLine(message);
		vscode.window.showWarningMessage(message);
		return;
	}
	try {
		const [canonicalRoot, canonicalFile] = await Promise.all([
			fs.realpath(workspaceRoot),
			fs.realpath(resolved),
		]);
		const relative = path.relative(canonicalRoot, canonicalFile);
		if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
			throw new Error('The finding file is outside the audited workspace.');
		}
		const document = await vscode.workspace.openTextDocument(vscode.Uri.file(canonicalFile));
		if (finding.line > document.lineCount) {
			throw new Error(`Finding line ${finding.line} is no longer present in ${finding.file_path}.`);
		}
		const position = new vscode.Position(finding.line - 1, 0);
		const editor = await vscode.window.showTextDocument(document, {
			selection: new vscode.Range(position, position),
		});
		editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
	} catch (error) {
		const message = `Could not open finding location ${finding.file_path}:${finding.line}: ${messageOf(error)}`;
		output.appendLine(message);
		vscode.window.showWarningMessage(message);
	}
}
