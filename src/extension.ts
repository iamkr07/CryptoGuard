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
import {
	classifyFindingRescan,
	formatPreviewContext,
	RemediationPreviewError,
	RemediationPreviewManager,
	type ApplyRemediationResult,
	remediationFindingIdentity,
	type KeepPreviewResult,
} from './remediationPreview';

const AUDIT_COMMAND = 'cryptoguard.auditWorkspace';
const NAVIGATE_COMMAND = 'cryptoguard.navigateToFinding';
const FILTER_COMMAND = 'cryptoguard.filterFindingsBySeverity';
const PREVIEW_COMMAND = 'cryptoguard.previewRemediation';
const KEEP_PREVIEW_COMMAND = 'cryptoguard.keepRemediationPreview';
const REJECT_PREVIEW_COMMAND = 'cryptoguard.rejectRemediationPreview';
const APPLY_PREVIEW_COMMAND = 'cryptoguard.applyRemediationPreview';
let activeRunner: WorkspaceAuditRunner | undefined;
let activePreviewManager: RemediationPreviewManager | undefined;
let commandRunning = false;
let applicationRunning = false;
let auditSequence = 0;
let completedAuditSequence = 0;
let activeAuditRoot: string | undefined;
let lastReport: EngineAuditReport | undefined;
let lastWorkspaceRoot: string | undefined;
let lastWorkspaceFolder: vscode.WorkspaceFolder | undefined;

function messageOf(error: unknown): string {
	return error instanceof Error ? error.message : 'Unexpected CryptoGuard error.';
}

function samePath(left: string, right: string): boolean {
	const resolvedLeft = path.resolve(left);
	const resolvedRight = path.resolve(right);
	return process.platform === 'win32'
		? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
		: resolvedLeft === resolvedRight;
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
	const previewManager = new RemediationPreviewManager();
	activePreviewManager = previewManager;

	const auditCommand = vscode.commands.registerCommand(
		AUDIT_COMMAND,
		async (requestedFolder?: vscode.WorkspaceFolder) => {
			if (applicationRunning) {
				const message = 'A CryptoGuard remediation application is in progress.';
				output.appendLine(message);
				vscode.window.showWarningMessage(message);
				return;
			}
			if (commandRunning) {
				const message = 'A CryptoGuard workspace audit is already running.';
				output.appendLine(message);
				vscode.window.showWarningMessage(message);
				return;
			}
			commandRunning = true;
			const sequence = ++auditSequence;

			try {
				let folder: vscode.WorkspaceFolder | undefined;
				if (requestedFolder) {
					folder = vscode.workspace.workspaceFolders?.includes(requestedFolder)
						? requestedFolder
						: undefined;
				} else {
					folder = await selectWorkspaceFolder();
				}
				if (!folder) {
					if (requestedFolder) {
						throw new WorkspaceUnavailableError(
							'The audited workspace folder is no longer available for rescanning.'
						);
					}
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
				lastWorkspaceFolder = undefined;
				previewManager.reset();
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
				lastWorkspaceFolder = folder;
				completedAuditSequence = sequence;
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
				lastWorkspaceFolder = undefined;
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

	const previewCommand = vscode.commands.registerCommand(
		PREVIEW_COMMAND,
		async () => previewRemediation(output, previewManager)
	);
	const keepPreviewCommand = vscode.commands.registerCommand(
		KEEP_PREVIEW_COMMAND,
		async () => keepActivePreview(output, previewManager)
	);
	const rejectPreviewCommand = vscode.commands.registerCommand(
		REJECT_PREVIEW_COMMAND,
		() => rejectActivePreview(output, previewManager)
	);
	const applyPreviewCommand = vscode.commands.registerCommand(
		APPLY_PREVIEW_COMMAND,
		async () => applyActivePreview(output, previewManager)
	);

	const workspaceFolderListener = vscode.workspace.onDidChangeWorkspaceFolders(event => {
		const activeRoot = activeAuditRoot;
		for (const folder of event.removed) {
			previewManager.invalidateWorkspaceRoot(folder.uri.fsPath);
		}
		if (!commandRunning || !activeRoot) {
			return;
		}
		if (event.removed.some(folder => samePath(folder.uri.fsPath, activeRoot))) {
			output.appendLine('The audited workspace folder was removed; cancelling the incomplete audit.');
			runner.terminate();
		}
	});

	context.subscriptions.push(
		output,
		auditCommand,
		navigateCommand,
		filterCommand,
		previewCommand,
		keepPreviewCommand,
		rejectPreviewCommand,
		applyPreviewCommand,
		workspaceFolderListener,
		previewManager,
		{ dispose: () => runner.terminate() }
	);
}

export function deactivate(): void {
	activeRunner?.terminate();
	activeRunner = undefined;
	activePreviewManager?.dispose();
	activePreviewManager = undefined;
	commandRunning = false;
	applicationRunning = false;
	auditSequence = 0;
	completedAuditSequence = 0;
	lastReport = undefined;
	lastWorkspaceRoot = undefined;
	lastWorkspaceFolder = undefined;
}

export async function rescanAfterRemediation(
	previousFinding: AuditFindingReport,
	runRescan: () => Promise<readonly AuditFindingReport[] | undefined>,
): Promise<'incomplete' | 'disappeared' | 'changed' | 'remains'> {
	const findings = await runRescan();
	return findings
		? classifyFindingRescan(previousFinding, findings)
		: 'incomplete';
}

async function previewRemediation(
	output: vscode.OutputChannel,
	previewManager: RemediationPreviewManager
): Promise<void> {
	if (!lastReport || !lastWorkspaceRoot) {
		vscode.window.showInformationMessage(
			'Run a completed CryptoGuard audit before previewing remediation.'
		);
		return;
	}
	const report = lastReport;
	const auditedRoot = lastWorkspaceRoot;
	const choices = report.static_analysis.findings
		.filter(finding => finding.remediation_advice?.proposal)
		.map(finding => ({
			label: `[${(finding.severity ?? 'UNKNOWN').toUpperCase()}] ${safeRuleId(finding.rule_id)}`,
			description: finding.file_path
				? `${finding.file_path}:${finding.line ?? '?'}`
				: 'Source location unavailable',
			detail: finding.remediation_advice?.proposal?.source_preview
				|| finding.remediation_advice?.proposal?.source_edit
				? 'Source-specific preview available'
				: 'Guidance/template only; no source-specific edit is available',
			finding,
		}));
	if (!choices.length) {
		vscode.window.showInformationMessage(
			'No remediation proposals are available for this audit.'
		);
		return;
	}
	const selected = await vscode.window.showQuickPick(choices, {
		placeHolder: 'Select a supported remediation proposal to preview',
		matchOnDescription: true,
	});
	if (!selected) {
		return;
	}
	if (lastReport !== report || lastWorkspaceRoot !== auditedRoot) {
		vscode.window.showWarningMessage(
			'The audit changed while selecting a proposal. Run a fresh audit and preview again.'
		);
		return;
	}
	const rootStillOpen = vscode.workspace.workspaceFolders?.some(
		folder => samePath(folder.uri.fsPath, auditedRoot)
	);
	if (!rootStillOpen) {
		vscode.window.showWarningMessage(
			'The audited workspace folder is no longer available. Run a fresh audit.'
		);
		return;
	}
	try {
		const preview = await previewManager.open(auditedRoot, selected.finding);
		for (const line of formatPreviewContext(selected.finding)) {
			output.appendLine(line);
		}
		output.appendLine(
			`Remediation diff opened for ${safeRuleId(selected.finding.rule_id)}. No source was changed.`
		);
		output.show(true);
		const action = await vscode.window.showInformationMessage(
			`Review the ${safeRuleId(selected.finding.rule_id)} diff. No source has been changed.`,
			'Keep',
			'Undo / Reject'
		);
		if (action === 'Keep') {
			await keepPreview(output, previewManager, preview.id);
		} else if (action === 'Undo / Reject') {
			rejectPreview(output, previewManager, preview.id);
		}
	} catch (error) {
		const message = error instanceof RemediationPreviewError
			? error.message
			: 'CryptoGuard could not open this remediation preview.';
		output.appendLine(`Remediation preview unavailable: ${message}`);
		vscode.window.showWarningMessage(message);
	}
}

async function keepActivePreview(
	output: vscode.OutputChannel,
	previewManager: RemediationPreviewManager
): Promise<void> {
	const previewId = previewManager.getActivePreviewId();
	if (!previewId) {
		vscode.window.showInformationMessage(
			'There is no active CryptoGuard remediation preview to keep.'
		);
		return;
	}
	await keepPreview(output, previewManager, previewId);
}

async function keepPreview(
	output: vscode.OutputChannel,
	previewManager: RemediationPreviewManager,
	previewId: string
): Promise<void> {
	const result: KeepPreviewResult = await previewManager.keep(previewId);
	const messages: Record<KeepPreviewResult, string> = {
		approved: 'Proposal approval recorded in memory. No source was changed; use Apply Approved Remediation Proposal to apply it.',
		already_approved: 'This proposal was already approved. No source was changed.',
		stale_source: 'The source changed or was removed. The proposal was rejected and must be previewed from a fresh audit.',
		rejected: 'This proposal was rejected and cannot be kept.',
		not_found: 'This preview is no longer available.',
	};
	output.appendLine(messages[result]);
	vscode.window.showInformationMessage(messages[result]);
}

function rejectActivePreview(
	output: vscode.OutputChannel,
	previewManager: RemediationPreviewManager
): void {
	const previewId = previewManager.getActivePreviewId();
	if (!previewId) {
		vscode.window.showInformationMessage(
			'There is no active CryptoGuard remediation preview to reject.'
		);
		return;
	}
	rejectPreview(output, previewManager, previewId);
}

function rejectPreview(
	output: vscode.OutputChannel,
	previewManager: RemediationPreviewManager,
	previewId: string
): void {
	const rejected = previewManager.reject(previewId);
	const message = rejected
		? 'Proposal rejected. Its virtual preview was discarded; the source was not changed.'
		: 'This preview is no longer available.';
	output.appendLine(message);
	vscode.window.showInformationMessage(message);
}

async function applyActivePreview(
	output: vscode.OutputChannel,
	previewManager: RemediationPreviewManager,
): Promise<void> {
	if (commandRunning || applicationRunning) {
		vscode.window.showWarningMessage(
			'Audit or remediation application is already in progress.'
		);
		return;
	}
	const proposalId = previewManager.getActivePreviewId();
	const approved = proposalId
		? previewManager.getApprovedProposal(proposalId)
		: undefined;
	if (!proposalId || !approved) {
		vscode.window.showInformationMessage(
			'Preview and explicitly keep a remediation proposal before applying it.'
		);
		return;
	}
	if (!lastReport || !lastWorkspaceRoot) {
		vscode.window.showWarningMessage(
			'The audit result is no longer available. Run a fresh audit before applying this proposal.'
		);
		return;
	}
	if (!samePath(lastWorkspaceRoot, approved.workspaceRoot)) {
		vscode.window.showWarningMessage(
			'The approved proposal does not belong to the current audit workspace.'
		);
		return;
	}
	const folder = lastWorkspaceFolder &&
		vscode.workspace.workspaceFolders?.includes(lastWorkspaceFolder)
		? lastWorkspaceFolder
		: undefined;
	if (!folder || !samePath(folder.uri.fsPath, approved.workspaceRoot)) {
		previewManager.invalidateWorkspaceRoot(approved.workspaceRoot);
		vscode.window.showWarningMessage(
			'The proposal workspace is no longer open. The approval was invalidated.'
		);
		return;
	}
	const previousFinding = lastReport.static_analysis.findings.find(finding =>
		remediationFindingIdentity(finding) === approved.findingIdentity
	);
	if (!previousFinding) {
		vscode.window.showWarningMessage(
			'The approved proposal no longer matches a finding in the current audit.'
		);
		return;
	}

	applicationRunning = true;
	let result: ApplyRemediationResult;
	try {
		result = await previewManager.apply(proposalId);
	} finally {
		applicationRunning = false;
	}
	const messages: Record<ApplyRemediationResult, string> = {
		applied: 'The exact approved edit was saved. CryptoGuard is rescanning the same workspace.',
		not_found: 'This proposal is no longer available.',
		not_approved: 'Only an explicitly kept proposal can be applied.',
		rejected: 'This proposal was rejected and cannot be applied.',
		consumed: 'This proposal has already been consumed or an earlier application attempt failed.',
		stale_source: 'The source changed or moved; the approval was invalidated. Run a fresh audit.',
		unsaved_changes: 'The source has unsaved editor changes. Save or discard them, then run a fresh audit and review.',
		read_only: 'The source file is read-only or not writable. No edit was saved.',
		edit_rejected: 'VS Code rejected the edit. The proposal cannot be retried; inspect the file and run a fresh audit.',
		save_failed: 'Saving failed, but the attempted edit was safely rolled back. Run a fresh audit before retrying.',
		concurrent_change: 'The document changed during application. No automatic overwrite or recovery was attempted; inspect the editor and file.',
		rollback_failed: 'Application could not be verified and a safe rollback was not possible. Inspect the editor and file; do not overwrite intervening changes.',
	};
	output.appendLine(messages[result]);
	if (result !== 'applied') {
		vscode.window.showWarningMessage(messages[result]);
		return;
	}
	vscode.window.showInformationMessage(messages.applied);
	try {
		const previousSequence = auditSequence;
		const status = await rescanAfterRemediation(previousFinding, async () => {
			await vscode.commands.executeCommand(AUDIT_COMMAND, folder);
			return completedAuditSequence > previousSequence &&
				lastReport &&
				lastWorkspaceRoot &&
				samePath(lastWorkspaceRoot, folder.uri.fsPath)
				? lastReport.static_analysis.findings
				: undefined;
		});
		if (status === 'incomplete') {
			const message = 'Rescan did not complete. Remediation verification is incomplete; no security conclusion can be drawn.';
			output.appendLine(message);
			vscode.window.showWarningMessage(message);
			return;
		}
		const rescanMessages = {
			disappeared: 'The original finding was not present in the rescan. This does not prove the workspace is secure.',
			changed: 'The original finding changed; one or more findings with the same rule and file remain.',
			remains: 'The original finding remains after the rescan.',
		};
		output.appendLine(rescanMessages[status]);
		output.show(true);
		vscode.window.showInformationMessage(rescanMessages[status]);
	} catch {
		const message = 'Rescan failed or was cancelled. Verification is incomplete; no security conclusion can be drawn.';
		output.appendLine(message);
		vscode.window.showWarningMessage(message);
	}
}

function safeRuleId(ruleId: string | null): string {
	return ruleId && /^[A-Za-z0-9_-]{1,32}$/.test(ruleId)
		? ruleId
		: 'finding';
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
