import { ChildProcess, SpawnOptions, spawn, spawnSync } from 'child_process';
import { createHash } from 'crypto';
import { EventEmitter } from 'events';
import { PassThrough } from 'stream';
import * as assert from 'assert';
import {
	chmodSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import {
	AuditAlreadyRunningError,
	AuditCancelledError,
	AuditProcessError,
	type AuditFindingReport,
	type DynamicAnalysisReport,
	type DynamicCoverageReport,
	type EngineAuditReport,
	EngineNotFoundError,
	InvalidAuditOutputError,
	PythonUnavailableError,
	type RuntimeObservationReport,
	WorkspaceAuditRunner,
	WorkspaceSelectionRequiredError,
	WorkspaceUnavailableError,
	formatAuditReport,
	parseAuditOutput,
	resolveFindingSourcePath,
	resolveWorkspaceFolder,
	resolveWorkspacePath,
} from '../audit';
import {
	classifyFindingRescan,
	formatPreviewContext,
	isWithinWorkspaceRoot,
	RemediationPreviewError,
	RemediationPreviewManager,
} from '../remediationPreview';
import { rescanAfterRemediation } from '../extension';

interface SpawnCall {
	command: string;
	args: string[];
	options: SpawnOptions;
	child: FakeChildProcess;
}

class FakeChildProcess extends EventEmitter {
	readonly stdout = new PassThrough();
	readonly stderr = new PassThrough();
	readonly killSignals: Array<NodeJS.Signals | undefined> = [];

	kill(signal?: NodeJS.Signals): boolean {
		this.killSignals.push(signal);
		setImmediate(() => this.close(null, signal ?? null));
		return true;
	}

	finish(code: number, stdout = '', stderr = ''): void {
		this.stdout.end(stdout);
		this.stderr.end(stderr);
		setImmediate(() => this.close(code, null));
	}

	private close(code: number | null, signal: NodeJS.Signals | null): void {
		this.emit('close', code, signal);
	}
}

let extensionRoot: string;
let workspaceRoot: string;

suite('CryptoGuard extension audit integration', () => {
	suiteSetup(() => {
		extensionRoot = mkdtempSync(path.join(os.tmpdir(), 'cryptoguard-extension-'));
		workspaceRoot = mkdtempSync(path.join(os.tmpdir(), 'cryptoguard workspace-'));
	});

	suiteTeardown(async () => {
		for (const document of [...vscode.workspace.textDocuments]) {
			if (
				document.uri.scheme === 'file' &&
				isWithinWorkspaceRoot(workspaceRoot, document.uri.fsPath)
			) {
				await vscode.window.showTextDocument(document);
				await vscode.commands.executeCommand(
					'workbench.action.revertAndCloseActiveEditor'
				);
			}
		}
		await new Promise(resolve => setTimeout(resolve, 250));
		rmSync(extensionRoot, { recursive: true, force: true });
		rmSync(workspaceRoot, { recursive: true, force: true });
	});

	test('resolves an active workspace folder and preserves Windows paths', () => {
		const first = {
			name: 'first',
			uri: { scheme: 'file', fsPath: 'C:\\work\\first folder' },
		};
		const active = {
			name: 'active',
			uri: { scheme: 'file', fsPath: 'C:\\work\\active folder' },
		};

		assert.strictEqual(resolveWorkspaceFolder([first, active], active), active);
		assert.strictEqual(
			resolveWorkspacePath(active),
			path.resolve('C:\\work\\active folder')
		);
	});

	test('declares the workspace audit command in the extension manifest', () => {
		const manifest = JSON.parse(
			readFileSync(path.resolve(__dirname, '../../package.json'), 'utf8')
		) as {
			contributes: {
				commands: Array<{ command: string; title: string }>;
			};
			activationEvents: string[];
		};
		assert.ok(manifest.contributes.commands.some(command =>
			command.command === 'cryptoguard.auditWorkspace' &&
			command.title === 'CryptoGuard: Audit Workspace'
		));
		assert.ok(manifest.contributes.commands.some(command =>
			command.command === 'cryptoguard.navigateToFinding'
		));
		assert.ok(manifest.contributes.commands.some(command =>
			command.command === 'cryptoguard.filterFindingsBySeverity'
		));
		assert.ok(manifest.contributes.commands.some(command =>
			command.command === 'cryptoguard.previewRemediation'
		));
		assert.ok(manifest.contributes.commands.some(command =>
			command.command === 'cryptoguard.keepRemediationPreview'
		));
		assert.ok(manifest.contributes.commands.some(command =>
			command.command === 'cryptoguard.rejectRemediationPreview'
		));
		assert.ok(manifest.contributes.commands.some(command =>
			command.command === 'cryptoguard.applyRemediationPreview'
		));
		assert.ok(manifest.activationEvents.includes(
			'onCommand:cryptoguard.navigateToFinding'
		));
	});

	test('opens a native diff for the exact finding source and keeps source unchanged', async () => {
		const source = 'cipher = AES.new(key, AES.MODE_ECB)\n';
		const proposed = 'cipher = AES.new(key, AES.MODE_GCM)\n';
		const sourcePath = path.join(workspaceRoot, 'preview.py');
		writeFileSync(sourcePath, source, 'utf8');
		let originalUri: vscode.Uri | undefined;
		let proposedUri: vscode.Uri | undefined;
		let diffTitle = '';
		const manager = new RemediationPreviewManager((original, replacement, title) => {
			originalUri = original;
			proposedUri = replacement;
			diffTitle = title;
			return Promise.resolve(undefined);
		});
		try {
			const prepared = await manager.open(
				workspaceRoot,
				previewFinding(source, proposed)
			);
			assert.strictEqual(
				originalUri?.fsPath.toLowerCase(),
				sourcePath.toLowerCase()
			);
			assert.strictEqual(proposedUri?.toString(), prepared.proposedUri.toString());
			assert.match(diffTitle, /CG002/);
			const proposedDocument = await vscode.workspace.openTextDocument(
				prepared.proposedUri
			);
			assert.deepStrictEqual(proposedDocument.getText().split('\n'), [
				'cipher = AES.new(key, AES.MODE_GCM)',
				'',
			]);
			assert.deepStrictEqual(source.split('\n'), [
				'cipher = AES.new(key, AES.MODE_ECB)',
				'',
			]);
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
			assert.strictEqual(await manager.keep(prepared.id), 'approved');
			assert.strictEqual(await manager.keep(prepared.id), 'already_approved');
			assert.strictEqual(manager.getStatus(prepared.id), 'approved');
			const approvedProposal = manager.getApprovedProposals()[0];
			assert.strictEqual(approvedProposal.id, prepared.id);
			assert.strictEqual(approvedProposal.sourceSha256, prepared.sourceSha256);
			assert.strictEqual(
				approvedProposal.expectedText,
				'cipher = AES.new(key, AES.MODE_ECB)'
			);
			assert.strictEqual(
				approvedProposal.replacement,
				'cipher = AES.new(key, AES.MODE_GCM)'
			);
			assert.strictEqual(approvedProposal.findingIdentity.length, 64);
			assert.strictEqual(manager.reject(prepared.id), true);
			assert.deepStrictEqual(manager.getApprovedProposals(), []);
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
		} finally {
			const sourceDocument = vscode.workspace.textDocuments.find(document =>
				document.uri.scheme === 'file' &&
				path.resolve(document.uri.fsPath) === path.resolve(sourcePath)
			);
			if (sourceDocument) {
				await vscode.window.showTextDocument(sourceDocument);
				await vscode.commands.executeCommand(
					'workbench.action.revertAndCloseActiveEditor'
				);
			}
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('rejects repeated actions idempotently and discards virtual preview text', async () => {
		const source = 'value = 1\n';
		const proposed = 'value = 2\n';
		const sourcePath = path.join(workspaceRoot, 'reject-preview.py');
		writeFileSync(sourcePath, source, 'utf8');
		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			const preview = await manager.open(
				workspaceRoot,
				previewFinding(source, proposed, 'reject-preview.py')
			);
			assert.strictEqual(manager.reject(preview.id), true);
			assert.strictEqual(manager.reject(preview.id), true);
			assert.strictEqual(manager.getStatus(preview.id), 'rejected');
			assert.strictEqual(await manager.keep(preview.id), 'rejected');
			assert.strictEqual(await manager.apply(preview.id), 'rejected');
			const discarded = await vscode.workspace.openTextDocument(preview.proposedUri);
			assert.strictEqual(discarded.getText(), '');
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('a new audit reset invalidates previously approved proposals', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'reset-approval.py');
		writeFileSync(sourcePath, source, 'utf8');
		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			const preview = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 2\n', 'reset-approval.py')
			);
			assert.strictEqual(await manager.keep(preview.id), 'approved');
			manager.reset();
			assert.deepStrictEqual(manager.getApprovedProposals(), []);
			assert.strictEqual(await manager.apply(preview.id), 'not_found');
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('applies only the explicitly approved single-line edit and consumes it once', async () => {
		const source = 'value = 1\n';
		const replacement = 'value = 2\n';
		const sourcePath = path.join(workspaceRoot, 'apply-preview.py');
		writeFileSync(sourcePath, source, 'utf8');
		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			const finding = previewFinding(source, replacement, 'apply-preview.py');
			const proposal = finding.remediation_advice?.proposal;
			assert.ok(proposal);
			delete proposal.source_preview;
			proposal.source_edit = {
				proposal_id: 'cg-proposal-apply-01',
				rule_id: 'CG002',
				file_path: 'apply-preview.py',
				original_sha256: createHash('sha256').update(source).digest('hex'),
				line: 1,
				expected_text: 'value = 1',
				replacement: 'value = 2',
			};
			const preview = await manager.open(
				workspaceRoot,
				finding
			);
			assert.strictEqual(preview.id, 'cg-proposal-apply-01');
			assert.strictEqual(manager.getApprovedProposal(preview.id), undefined);
			assert.strictEqual(await manager.apply(preview.id), 'not_approved');
			assert.strictEqual(await manager.keep(preview.id), 'approved');
			assert.strictEqual(await manager.apply(preview.id), 'applied');
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), replacement);
			assert.strictEqual(await manager.apply(preview.id), 'consumed');
			assert.strictEqual(manager.getApprovedProposal(preview.id), undefined);
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('parses, previews, approves, applies, and rescans a source-bound CG008 edit', async function () {
		this.timeout(15_000);
		const source = [
			'import random',
			'import secrets',
			'key = random.getrandbits(256)',
			'',
		].join('\n');
		const replacement = 'key = secrets.randbits(256)';
		const sourcePath = path.join(workspaceRoot, 'cg008-source-edit.py');
		writeFileSync(sourcePath, source, 'utf8');
		const initialReport = runPythonBridge(workspaceRoot);
		const parsedFinding = initialReport.static_analysis.findings.find(
			item => item.rule_id === 'CG008' &&
				item.file_path === 'cg008-source-edit.py'
		);
		assert.ok(parsedFinding);
		const sourceEdit = parsedFinding.remediation_advice?.proposal?.source_edit;
		assert.ok(sourceEdit);
		assert.strictEqual(sourceEdit.expected_text, 'key = random.getrandbits(256)');
		assert.strictEqual(sourceEdit.replacement, replacement);
		assert.strictEqual(
			sourceEdit.original_sha256,
			createHash('sha256').update(readFileSync(sourcePath)).digest('hex')
		);
		const manager = new RemediationPreviewManager(
			() => Promise.resolve(undefined)
		);
		try {
			const preview = await manager.open(workspaceRoot, parsedFinding);
			const proposedDocument = await vscode.workspace.openTextDocument(
				preview.proposedUri
			);
			assert.match(proposedDocument.getText(), /key = secrets\.randbits\(256\)/);
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
			assert.strictEqual(await manager.keep(preview.id), 'approved');
			assert.strictEqual(await manager.apply(preview.id), 'applied');
			assert.strictEqual(
				readFileSync(sourcePath, 'utf8'),
				source.replace('key = random.getrandbits(256)', replacement)
			);
			assert.strictEqual(await manager.apply(preview.id), 'consumed');
			const rescannedReport = runPythonBridge(workspaceRoot);
			assert.strictEqual(
				await rescanAfterRemediation(parsedFinding, async () =>
					rescannedReport.static_analysis.findings
				),
				'disappeared'
			);
		} finally {
			const sourceDocument = vscode.workspace.textDocuments.find(document =>
				document.uri.scheme === 'file' &&
				path.resolve(document.uri.fsPath) === path.resolve(sourcePath)
			);
			if (sourceDocument) {
				await vscode.window.showTextDocument(sourceDocument);
				await vscode.commands.executeCommand(
					'workbench.action.revertAndCloseActiveEditor'
				);
			}
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('refuses to apply to an unsaved editor buffer or a stale source', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'unsafe-apply.py');
		writeFileSync(sourcePath, source, 'utf8');
		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			const unsaved = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 2\n', 'unsafe-apply.py')
			);
			assert.strictEqual(await manager.keep(unsaved.id), 'approved');
			const document = await vscode.workspace.openTextDocument(vscode.Uri.file(sourcePath));
			const editor = await vscode.window.showTextDocument(document);
			await editor.edit(builder => builder.insert(new vscode.Position(0, 0), '# unsaved\n'));
			assert.strictEqual(await manager.apply(unsaved.id), 'unsaved_changes');
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
			await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor');

			writeFileSync(sourcePath, source, 'utf8');
			const stale = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 3\n', 'unsafe-apply.py')
			);
			assert.strictEqual(await manager.keep(stale.id), 'approved');
			writeFileSync(sourcePath, 'value = 4\n', 'utf8');
			assert.strictEqual(await manager.apply(stale.id), 'stale_source');
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), 'value = 4\n');
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('rejects read-only files before issuing a document edit', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'readonly-apply.py');
		writeFileSync(sourcePath, source, 'utf8');
		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			const preview = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 2\n', 'readonly-apply.py')
			);
			assert.strictEqual(await manager.keep(preview.id), 'approved');
			chmodSync(sourcePath, 0o444);
			assert.strictEqual(await manager.apply(preview.id), 'read_only');
			chmodSync(sourcePath, 0o666);
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
		} finally {
			chmodSync(sourcePath, 0o666);
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('rolls back a failed save only while the result and file snapshot still match', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'rollback-apply.py');
		writeFileSync(sourcePath, source, 'utf8');
		let saveCount = 0;
		const manager = new RemediationPreviewManager(
			() => Promise.resolve(undefined),
			document => {
				saveCount += 1;
				writeFileSync(sourcePath, document.getText(), 'utf8');
				return Promise.resolve(saveCount > 1);
			}
		);
		try {
			const preview = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 2\n', 'rollback-apply.py')
			);
			assert.strictEqual(await manager.keep(preview.id), 'approved');
			assert.strictEqual(await manager.apply(preview.id), 'save_failed');
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
			assert.strictEqual(manager.getStatus(preview.id), 'failed');
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('does not roll back over an intervening file change', async () => {
		const source = 'value = 1\n';
		const externalChange = 'value = user_change\n';
		const sourcePath = path.join(workspaceRoot, 'intervening-apply.py');
		writeFileSync(sourcePath, source, 'utf8');
		const manager = new RemediationPreviewManager(
			() => Promise.resolve(undefined),
			() => {
				writeFileSync(sourcePath, externalChange, 'utf8');
				return Promise.resolve(false);
			}
		);
		try {
			const preview = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 2\n', 'intervening-apply.py')
			);
			assert.strictEqual(await manager.keep(preview.id), 'approved');
			assert.strictEqual(await manager.apply(preview.id), 'rollback_failed');
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), externalChange);
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('rejects approval when the source becomes stale or is deleted', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'stale-preview.py');
		writeFileSync(sourcePath, source, 'utf8');
		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			const stale = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 2\n', 'stale-preview.py')
			);
			writeFileSync(sourcePath, 'value = 3\n', 'utf8');
			assert.strictEqual(await manager.keep(stale.id), 'stale_source');
			assert.strictEqual(manager.getStatus(stale.id), 'rejected');

			writeFileSync(sourcePath, source, 'utf8');
			const deleted = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 4\n', 'stale-preview.py')
			);
			rmSync(sourcePath, { force: true });
			assert.strictEqual(await manager.keep(deleted.id), 'stale_source');
			assert.strictEqual(manager.getStatus(deleted.id), 'rejected');
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('invalidates an in-flight preview when its workspace folder is removed', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'removed-preview.py');
		writeFileSync(sourcePath, source, 'utf8');
		let notifyDiffOpen: (() => void) | undefined;
		let completeDiffOpen: (() => void) | undefined;
		const diffOpening = new Promise<void>(resolve => {
			notifyDiffOpen = resolve;
		});
		const diffGate = new Promise<void>(resolve => {
			completeDiffOpen = resolve;
		});
		const manager = new RemediationPreviewManager(() => {
			notifyDiffOpen?.();
			return diffGate;
		});
		try {
			const opening = manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 2\n', 'removed-preview.py')
			);
			await diffOpening;
			manager.invalidateWorkspaceRoot(workspaceRoot);
			completeDiffOpen?.();
			await assert.rejects(opening, /workspace changed while this proposal was opening/i);
			assert.strictEqual(manager.getActivePreviewId(), undefined);
			assert.deepStrictEqual(manager.getApprovedProposals(), []);

			manager.reset();
			const approved = await manager.open(
				workspaceRoot,
				previewFinding(source, 'value = 3\n', 'removed-preview.py')
			);
			assert.strictEqual(await manager.keep(approved.id), 'approved');
			manager.invalidateWorkspaceRoot(workspaceRoot);
			assert.strictEqual(await manager.apply(approved.id), 'rejected');
			assert.deepStrictEqual(manager.getApprovedProposals(), []);
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('rejects traversal, mismatched source files, and guidance-only proposals', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'safe-preview.py');
		const otherPath = path.join(workspaceRoot, 'other.py');
		writeFileSync(sourcePath, source, 'utf8');
		writeFileSync(otherPath, source, 'utf8');
		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			await assert.rejects(
				manager.open(
					workspaceRoot,
					previewFinding(source, 'value = 2\n', `..${path.sep}outside.py`)
				),
				RemediationPreviewError
			);
			await assert.rejects(
				manager.open(
					workspaceRoot,
					previewFinding(source, 'value = 2\n', 'safe-preview.py', 'other.py')
				),
				RemediationPreviewError
			);
			const guidanceOnly = previewFinding(source, 'value = 2\n');
			delete guidanceOnly.remediation_advice?.proposal?.source_preview;
			if (guidanceOnly.remediation_advice) {
				guidanceOnly.remediation_advice.template = {
					language: 'python',
					code: 'secure_call(value)',
					assumptions: ['Generic example only'],
				};
			}
			await assert.rejects(
				manager.open(workspaceRoot, guidanceOnly),
				/No explicit source-specific edit/
			);
			await assert.rejects(
				manager.open(
					workspaceRoot,
					previewFinding(
						'value = 1\n',
						'value = 2\nother = 3\n',
						'safe-preview.py'
					)
				),
				/single-line source edit/
			);
			const twoLineSource = 'value = 1\nother = 1\n';
			writeFileSync(sourcePath, twoLineSource, 'utf8');
			await assert.rejects(
				manager.open(
					workspaceRoot,
					previewFinding(
						twoLineSource,
						'value = 2\nother = 2\n',
						'safe-preview.py'
					)
				),
				/ambiguous or changes more than the finding line/
			);
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
			rmSync(otherPath, { force: true });
		}
	});

	test('redacts secret-shaped remediation context and clears disposed previews', async () => {
		const source = 'value = 1\n';
		const sourcePath = path.join(workspaceRoot, 'secret-preview.py');
		writeFileSync(sourcePath, source, 'utf8');
		const finding = previewFinding(source, 'value = 2\n', 'secret-preview.py');
		finding.remediation_advice!.explanation.detected = 'api_key = "never-display-this-secret"';
		const context = formatPreviewContext(finding).join('\n');
		assert.doesNotMatch(context, /never-display-this-secret/);
		assert.match(context, /<redacted>/);

		const manager = new RemediationPreviewManager(() => Promise.resolve(undefined));
		try {
			const embeddedSecret = 'api_key = "never-display-this-secret"\nvalue = 1\n';
			const secretPath = path.join(workspaceRoot, 'embedded-secret.py');
			writeFileSync(secretPath, embeddedSecret, 'utf8');
			await assert.rejects(
				manager.open(
					workspaceRoot,
					previewFinding(
						embeddedSecret,
						'api_key = "never-display-this-secret"\nvalue = 2\n',
						'embedded-secret.py'
					)
				),
				error => {
					assert.ok(error instanceof RemediationPreviewError);
					assert.doesNotMatch(error.message, /never-display-this-secret/);
					return true;
				}
			);
			rmSync(secretPath, { force: true });

			const preview = await manager.open(workspaceRoot, finding);
			manager.dispose();
			assert.strictEqual(manager.getStatus(preview.id), undefined);
			await assert.rejects(
				manager.open(workspaceRoot, finding),
				RemediationPreviewError
			);
			assert.strictEqual(readFileSync(sourcePath, 'utf8'), source);
		} finally {
			manager.dispose();
			rmSync(sourcePath, { force: true });
		}
	});

	test('rejects a missing workspace and requests selection for ambiguous roots', () => {
		assert.throws(
			() => resolveWorkspaceFolder(undefined),
			WorkspaceUnavailableError
		);

		const folders = [
			{ name: 'one', uri: { scheme: 'file', fsPath: 'C:\\one' } },
			{ name: 'two', uri: { scheme: 'file', fsPath: 'C:\\two' } },
		];
		assert.throws(
			() => resolveWorkspaceFolder(folders),
			WorkspaceSelectionRequiredError
		);
	});

	test('rejects non-local workspace URIs', () => {
		assert.throws(
			() => resolveWorkspacePath({
				name: 'remote',
				uri: { scheme: 'vscode-remote', fsPath: '/workspace' },
			}),
			WorkspaceUnavailableError
		);
	});

	test('keeps finding navigation paths inside their selected workspace', () => {
		assert.strictEqual(
			resolveFindingSourcePath(workspaceRoot, 'src\\crypto.py'),
			path.resolve(workspaceRoot, 'src\\crypto.py')
		);
		assert.strictEqual(resolveFindingSourcePath(workspaceRoot, '..\\outside.py'), undefined);
		assert.strictEqual(resolveFindingSourcePath(workspaceRoot, extensionRoot), undefined);
		assert.strictEqual(resolveFindingSourcePath(workspaceRoot, ''), undefined);
		assert.strictEqual(
			isWithinWorkspaceRoot(workspaceRoot, path.join(workspaceRoot, 'inside.py')),
			true
		);
		assert.strictEqual(
			isWithinWorkspaceRoot(workspaceRoot, path.resolve(workspaceRoot, '..', 'outside.py')),
			false
		);
	});

	test('keeps malformed source lines as unavailable locations without losing findings', () => {
		const payload = auditFixture();
		payload.static_analysis.findings[0].line = 0;
		const result = parseAuditOutput(JSON.stringify(payload));

		assert.strictEqual(result.static_analysis.findings[0].line, null);
		assert.match(formatAuditReport(result), /Location: app\.py:\?/);
	});

	test('discovers the Windows Python launcher and passes its version flag', async () => {
		const { runner, calls } = createRunner(
			(child, index) => child.finish(
				0,
				index === 1 ? 'Python 3.13' : validReport()
			),
			{ platform: 'win32' }
		);

		await runner.run(workspaceRoot);

		assert.strictEqual(calls[0].command, 'py');
		assert.deepStrictEqual(calls[0].args, ['-3', '--version']);
		assert.strictEqual(calls[1].command, 'py');
	});

	test('reports Python discovery failure for a configured interpreter', async () => {
		const { runner, calls } = createRunner(
			child => setImmediate(() => child.emit('error', new Error('not found'))),
			{ pythonPath: 'missing-python.exe' }
		);

		await assert.rejects(runner.run(workspaceRoot), PythonUnavailableError);
		assert.strictEqual(calls.length, 1);
		assert.strictEqual(calls[0].command, 'missing-python.exe');
	});

	test('reports a missing engine before starting a process', async () => {
		const { runner, calls } = createRunner(
			child => child.finish(0, 'Python 3'),
			{ fileExists: () => false }
		);

		await assert.rejects(runner.run(workspaceRoot), EngineNotFoundError);
		assert.strictEqual(calls.length, 0);
	});

	test('rejects a workspace that is no longer an accessible directory', async () => {
		const { runner, calls } = createRunner(child => child.finish(0, 'Python 3'));
		const missingPath = path.join(workspaceRoot, 'missing');

		await assert.rejects(runner.run(missingPath), WorkspaceUnavailableError);
		assert.strictEqual(calls.length, 0);
	});

	test('runs the unified bridge with separate arguments and accepts its report', async () => {
		const pythonPath = 'C:\\Python Install\\python.exe';
		const { runner, calls } = createRunner(
			(child, index) => child.finish(
				0,
				index === 1 ? 'Python 3.13' : validReport()
			),
			{ pythonPath }
		);

		const result = await runner.run(workspaceRoot);
		const engineCall = calls[1];
		assert.strictEqual(result.finding_count, 2);
		assert.strictEqual(result.static_analysis.findings.length, 2);
		assert.strictEqual(result.dynamic_analysis.availability, 'unavailable');
		assert.strictEqual(result.dynamic_analysis.execution_occurred, false);
		assert.strictEqual(engineCall.command, pythonPath);
		assert.deepStrictEqual(engineCall.args, [
			'-m',
			'engine.extension_bridge',
			'--workspace',
			path.resolve(workspaceRoot),
		]);
		assert.strictEqual(engineCall.options.shell, false);
		assert.strictEqual(engineCall.options.cwd, path.resolve(extensionRoot));
		assert.strictEqual(engineCall.options.env?.PYTHONNOUSERSITE, '1');
	});

	test('reports file-level scanner progress and verifies workspace association', async () => {
		const messages: string[] = [];
		const { runner } = createRunner((child, index) => {
			child.finish(
				0,
				index === 1 ? 'Python 3' : validReport(),
				index === 1 ? '' : 'CRYPTOGUARD_PROGRESS 2 5\n'
			);
		}, { pythonPath: 'python' });

		await runner.run(workspaceRoot, message => messages.push(message));
		assert.ok(messages.includes('Scanning Python files: 2/5'));
		assert.ok(messages.includes('Discovering the configured Python interpreter...'));
	});

	test('rejects bridge results associated with a different workspace root', async () => {
		const payload = auditFixture();
		payload.project_root = extensionRoot;
		const { runner } = createRunner((child, index) => {
			child.finish(0, index === 1 ? 'Python 3' : JSON.stringify(payload));
		}, { pythonPath: 'python' });

		await assert.rejects(runner.run(workspaceRoot), InvalidAuditOutputError);
	});

	test('reports non-zero engine exit with bounded stderr detail', async () => {
		const { runner } = createRunner((child, index) => {
			if (index === 1) {
				child.finish(0, 'Python 3');
			} else {
				child.finish(5, '', 'engine failed');
			}
		}, { pythonPath: 'python' });

		await assert.rejects(
			runner.run(workspaceRoot),
			(error: unknown) =>
				error instanceof AuditProcessError &&
				error.message.includes('code 5') &&
				error.message.includes('engine failed')
		);
	});

	test('preserves structured invalid-workspace errors from the bridge', async () => {
		const { runner } = createRunner((child, index) => {
			if (index === 1) {
				child.finish(0, 'Python 3');
			} else {
				child.finish(2, JSON.stringify({
					schema_version: 2,
					error: 'invalid_workspace',
					message: 'Workspace disappeared',
				}));
			}
		}, { pythonPath: 'python' });

		await assert.rejects(
			runner.run(workspaceRoot),
			(error: unknown) =>
				error instanceof WorkspaceUnavailableError &&
				error.message === 'Workspace disappeared'
		);
	});

	test('reports unavailable dynamic analysis without implying a successful run', () => {
		const result = parseAuditOutput(validReport());
		const report = formatAuditReport(result);
		assert.strictEqual(result.dynamic_analysis.availability, 'unavailable');
		assert.strictEqual(result.dynamic_analysis.backend_registered, false);
		assert.strictEqual(result.dynamic_analysis.execution_occurred, false);
		assert.strictEqual(result.dynamic_analysis.runtime_observations.length, 0);
		assert.match(report, /Dynamic execution is unavailable/);
		assert.match(report, /Project execution actually occurred: no/);
		assert.match(report, /No runtime observation does not establish safety/);
	});

	test('reports an available backend as not executed when the audit is static-only', () => {
		const payload = auditFixture();
		payload.dynamic_analysis = dynamicFixture({
			availability: 'available',
			backend_registered: true,
			reason: 'The static workspace audit did not request dynamic execution.',
		});
		const result = parseAuditOutput(JSON.stringify(payload));
		const report = formatAuditReport(result);

		assert.strictEqual(result.dynamic_analysis.backend_registered, true);
		assert.strictEqual(result.dynamic_analysis.execution_occurred, false);
		assert.strictEqual(
			result.dynamic_analysis.coverage.execution_status,
			'not_requested'
		);
		assert.match(report, /Project execution actually occurred: no/);
		assert.doesNotMatch(report, /Dynamic execution is unavailable/);
	});

	test('formats runtime-provenance fixtures only with verified execution coverage', () => {
		const payload = runtimeFixture();
		const result = parseAuditOutput(JSON.stringify(payload));
		const report = formatAuditReport(result);

		assert.strictEqual(result.dynamic_analysis.runtime_observations.length, 1);
		assert.strictEqual(
			result.dynamic_analysis.runtime_observations[0].provenance,
			'instrumentation_hook'
		);
		assert.match(report, /Verified runtime observations: 1/);
		assert.match(report, /crypto_operation encrypt AES\/ECB/);
		assert.match(report, /Observed AES ECB/);
	});

	test('keeps synthetic observations out of the verified runtime section', () => {
		const payload = auditFixture();
		const event = eventFixture('test_fixture');
		payload.dynamic_analysis = dynamicFixture({
			synthetic_observations: [event],
			coverage: {
				observation_status: 'synthetic_events_observed',
				observed_event_categories: ['crypto_operation'],
				event_provenance_counts: { test_fixture: 1 },
			},
		});
		const result = parseAuditOutput(JSON.stringify(payload));
		const report = formatAuditReport(result);

		assert.strictEqual(result.dynamic_analysis.runtime_observations.length, 0);
		assert.strictEqual(result.dynamic_analysis.synthetic_observations.length, 1);
		assert.strictEqual(result.dynamic_analysis.execution_occurred, false);
		assert.match(report, /Verified runtime observations: 0/);
		assert.match(report, /Synthetic\/test observations/);
		assert.doesNotMatch(report, /Verified runtime observations: 1/);
	});

	test('surfaces unassessed coverage and unobserved paths explicitly', () => {
		const payload = auditFixture();
		payload.dynamic_analysis.unassessed_areas = [
			'Unsupported cryptographic APIs remain unassessed.',
		];
		payload.dynamic_analysis.unobserved_areas = [
			'Workspace code was not executed.',
		];
		payload.dynamic_analysis.coverage.unassessed_observations = [{
			kind: 'authentication',
			status: 'not_observed',
			run_id: 'run_0123456789abcdef0123456789abcdef',
			event_id: '123e4567-e89b-42d3-a456-426614174000',
			source_file: 'app.py',
			source_line: 12,
			evidence_source: 'instrumentation_hook',
			explanation: 'No verification observation was collected.',
		}];
		const result = parseAuditOutput(JSON.stringify(payload));
		const report = formatAuditReport(result);

		assert.strictEqual(result.dynamic_analysis.coverage.observation_status, 'not_assessed');
		assert.match(report, /Unobserved: Workspace code was not executed/);
		assert.match(report, /Unassessed: Unsupported cryptographic APIs/);
		assert.match(report, /Unassessed observation: authentication/);
	});

	test('preserves static-only finding fields and renders evidence separately', () => {
		const result = parseAuditOutput(validReport());
		const finding = result.static_analysis.findings[0];
		const report = formatAuditReport(result);

		assert.strictEqual(finding.evidence_source, 'static');
		assert.strictEqual(finding.severity, 'HIGH');
		assert.strictEqual(finding.confidence, 0.9);
		assert.strictEqual(finding.evidence, 'Static evidence: AES ECB');
		assert.strictEqual(finding.file_path, 'app.py');
		assert.strictEqual(finding.line, 10);
		assert.strictEqual(finding.remediation, 'Use an authenticated mode.');
		assert.match(report, /Evidence source: static/);
		assert.match(report, /Confidence: 0.9/);
	});

	test('parses and displays remediation guidance while filtering by severity', () => {
		const payload = auditFixture();
		payload.static_analysis.findings[0].api = 'Crypto.Cipher.AES.new';
		payload.static_analysis.findings[0].mode = 'ECB';
		payload.static_analysis.findings[0].library_version = 'reported-version';
		payload.static_analysis.findings[0].remediation_advice = {
			status: 'supported',
			applicability: 'context_dependent',
			recommendation_confidence: 'high',
			explanation: {
				detected: 'CG002: Insecure AES-ECB mode detected',
				risk: 'ECB reveals repeated plaintext patterns.',
				cryptographic_context: 'Authenticated encryption protects integrity.',
				why_correction_helps: 'Migration removes ECB pattern leakage.',
			},
			recommendation: 'Migrate encryption and decryption together.',
			template: null,
			limitations: ['A data migration plan is needed.'],
			proposal: {
				status: 'display_only',
				applied: false,
				correction: 'Migrate encryption and decryption together.',
				why_it_addresses_finding: 'It removes ECB pattern leakage.',
				required_imports: [],
				assumptions: ['Application configuration is reviewed.'],
				library_api_compatibility: 'No library-specific code is generated.',
				migration_considerations: ['A data migration plan is needed.'],
				manual_decisions: ['Choose a storage format.'],
				properties_preserved: ['Authenticated encryption'],
			},
			validation: {
				status: 'not_validated',
				checks: ['Advice structure checked.'],
				limitations: ['No code snippet was generated.'],
				fips203_requirement_ids: [],
				fips203_references: [],
			},
		};
		const result = parseAuditOutput(JSON.stringify(payload));
		const report = formatAuditReport(result, 'HIGH');

		assert.strictEqual(
			result.static_analysis.findings[0].remediation_advice?.recommendation_confidence,
			'high'
		);
		assert.match(report, /filtered from 2/);
		assert.match(report, /ECB reveals repeated plaintext patterns/);
		assert.match(report, /Migrate encryption and decryption together/);
		assert.match(report, /Proposal: display_only; applied: no/);
		assert.match(report, /Proposal validation: not_validated/);
		assert.match(report, /Cryptographic API: Crypto.Cipher.AES.new; mode: ECB/);
		assert.match(report, /Reported library version: reported-version/);
		assert.match(report, /Intended property: Authenticated encryption/);
		assert.doesNotMatch(report, /MLKEM001/);
		assert.match(report, /Dynamic execution is unavailable/);
	});

	test('parses explicit source-edit proposals and rejects mixed snapshot/edit contracts', () => {
		const source = 'value = 1\n';
		const finding = previewFinding(source, 'value = 2\n', 'app.py');
		const proposal = finding.remediation_advice?.proposal;
		assert.ok(proposal);
		delete proposal.source_preview;
		proposal.source_edit = {
			proposal_id: 'proposal-unique-001',
			rule_id: 'CG002',
			file_path: 'app.py',
			original_sha256: createHash('sha256').update(source).digest('hex'),
			line: 1,
			expected_text: 'value = 1',
			replacement: 'value = 2',
		};
		const parsed = parseAuditOutput(JSON.stringify(auditFixture([finding])));
		assert.deepStrictEqual(
			parsed.static_analysis.findings[0].remediation_advice?.proposal?.source_edit,
			proposal.source_edit
		);

		proposal.source_preview = {
			file_path: 'app.py',
			original_sha256: createHash('sha256').update(source).digest('hex'),
			proposed_source: 'value = 2\n',
		};
		assert.throws(
			() => parseAuditOutput(JSON.stringify(auditFixture([finding]))),
			InvalidAuditOutputError
		);
	});

	test('classifies disappeared, changed, and persistent findings after a rescan', () => {
		const previous = findingFixture('static', {
			rule_id: 'CG002',
			file_path: 'crypto.py',
			line: 7,
			evidence: 'AES ECB mode observed.',
		});
		const changed = {
			...previous,
			line: 8,
			evidence: 'AES ECB configuration remains.',
		};
		assert.strictEqual(classifyFindingRescan(previous, []), 'disappeared');
		assert.strictEqual(classifyFindingRescan(previous, [changed]), 'changed');
		assert.strictEqual(classifyFindingRescan(previous, [previous]), 'remains');
		assert.strictEqual(
			classifyFindingRescan(previous, [
				{ ...previous, rule_id: 'CG003', file_path: 'crypto.py' },
			]),
			'disappeared'
		);
	});

	test('runs one post-application rescan and treats missing results as incomplete', async () => {
		const previous = findingFixture('static', {
			rule_id: 'CG002',
			file_path: 'crypto.py',
			line: 7,
			evidence: 'AES ECB mode observed.',
		});
		let scanCalls = 0;
		const status = await rescanAfterRemediation(previous, async () => {
			scanCalls += 1;
			return [];
		});
		assert.strictEqual(status, 'disappeared');
		assert.strictEqual(scanCalls, 1);
		assert.strictEqual(
			await rescanAfterRemediation(previous, async () => undefined),
			'incomplete'
		);
		await assert.rejects(
			rescanAfterRemediation(previous, async () => {
				throw new Error('audit cancelled');
			}),
			/audit cancelled/
		);
	});

	test('formats runtime-only and mixed schema fixtures without merging evidence sources', () => {
		const runtimeOnly = runtimeFixture([]);
		const runtimeResult = parseAuditOutput(JSON.stringify(runtimeOnly));
		assert.strictEqual(runtimeResult.static_analysis.total_findings, 0);
		assert.strictEqual(runtimeResult.dynamic_analysis.runtime_findings.length, 1);

		const mixedResult = parseAuditOutput(JSON.stringify(runtimeFixture()));
		assert.strictEqual(mixedResult.static_analysis.total_findings, 2);
		assert.strictEqual(mixedResult.dynamic_analysis.runtime_findings.length, 1);
		assert.strictEqual(
			mixedResult.static_analysis.findings[0].evidence_source,
			'static'
		);
		assert.strictEqual(
			mixedResult.dynamic_analysis.runtime_findings[0].evidence_source,
			'runtime'
		);
		assert.strictEqual(
			mixedResult.dynamic_analysis.runtime_findings[0].severity,
			'HIGH'
		);
		assert.strictEqual(
			mixedResult.dynamic_analysis.runtime_findings[0].confidence,
			'high'
		);
		assert.strictEqual(
			mixedResult.dynamic_analysis.runtime_findings[0].evidence,
			'Observed AES ECB event in verified runtime instrumentation.'
		);
		assert.notStrictEqual(
			mixedResult.static_analysis.findings[0].evidence,
			mixedResult.dynamic_analysis.runtime_findings[0].evidence
		);
	});

	test('rejects runtime evidence without verified execution and rejects missing dynamic metadata', () => {
		const invalidRuntime = auditFixture();
		invalidRuntime.dynamic_analysis.runtime_observations = [
			eventFixture('instrumentation_hook'),
		];
		invalidRuntime.dynamic_analysis.coverage.observation_status =
			'runtime_events_observed';
		assert.throws(
			() => parseAuditOutput(JSON.stringify(invalidRuntime)),
			InvalidAuditOutputError
		);

		const missingDynamic = auditFixture();
		const incomplete: Record<string, unknown> = { ...missingDynamic };
		delete incomplete.dynamic_analysis;
		assert.throws(
			() => parseAuditOutput(JSON.stringify(incomplete)),
			InvalidAuditOutputError
		);
	});

	test('rejects malformed or unexpected engine output', async () => {
		const { runner } = createRunner(
			(child, index) => child.finish(0, index === 1 ? 'Python 3' : 'not-json'),
			{ pythonPath: 'python' }
		);

		await assert.rejects(runner.run(workspaceRoot), InvalidAuditOutputError);
		assert.throws(() => parseAuditOutput('{}'), InvalidAuditOutputError);
	});

	test('rejects overlapping audits and terminates the active child on disposal', async () => {
		let started!: () => void;
		const engineStarted = new Promise<void>(resolve => {
			started = resolve;
		});
		const { runner, calls } = createRunner((child, index) => {
			if (index === 1) {
				child.finish(0, 'Python 3');
			} else {
				started();
			}
		}, { pythonPath: 'python', timeoutMs: 5000 });

		const firstRun = runner.run(workspaceRoot);
		await engineStarted;
		await assert.rejects(
			runner.run(workspaceRoot),
			AuditAlreadyRunningError
		);
		runner.terminate();
		await assert.rejects(firstRun, AuditCancelledError);
		assert.deepStrictEqual(calls[1].child.killSignals, ['SIGTERM']);
	});

	test('kills the process and reports output-limit failure', async () => {
		const { runner, calls } = createRunner((child, index) => {
			if (index === 1) {
				child.finish(0, 'Python 3');
			} else {
				child.stdout.write('x'.repeat(2048));
			}
		}, {
			pythonPath: 'python',
			maxOutputBytes: 1024,
			timeoutMs: 5000,
		});

		await assert.rejects(
			runner.run(workspaceRoot),
			(error: unknown) =>
				error instanceof AuditProcessError &&
				error.message.includes('output exceeded')
		);
		assert.deepStrictEqual(calls[1].child.killSignals, ['SIGTERM']);
	});
});

function createRunner(
	respond: (child: FakeChildProcess, callIndex: number) => void,
	options: {
		pythonPath?: string;
		platform?: NodeJS.Platform;
		fileExists?: (filePath: string) => boolean;
		timeoutMs?: number;
		maxOutputBytes?: number;
	} = {}
): { runner: WorkspaceAuditRunner; calls: SpawnCall[] } {
	const calls: SpawnCall[] = [];
	const spawnProcess = ((
		command: string,
		args: string[],
		spawnOptions: SpawnOptions
	) => {
		const child = new FakeChildProcess();
		calls.push({ command, args, options: spawnOptions, child });
		respond(child, calls.length);
		return child as unknown as ChildProcess;
	}) as typeof spawn;

	const runner = new WorkspaceAuditRunner(extensionRoot, {
		...options,
		spawnProcess,
		fileExists: options.fileExists ?? (() => true),
	});
	return { runner, calls };
}

function validReport(): string {
	return JSON.stringify(auditFixture());
}

function auditFixture(
	findings = staticFindingFixtures(),
	dynamic = dynamicFixture()
): EngineAuditReport {
	const severityCounts: Record<string, number> = {};
	for (const finding of findings) {
		const severity = finding.severity ?? 'UNKNOWN';
		severityCounts[severity] = (severityCounts[severity] ?? 0) + 1;
	}
	return {
		schema_version: 2,
		project_root: path.resolve(workspaceRoot),
		files_discovered: 5,
		files_scanned: 5,
		files_skipped: 0,
		finding_count: findings.length,
		report: 'CryptoGuard static report fixture',
		static_analysis: {
			total_findings: findings.length,
			findings_by_severity: severityCounts,
			rule_ids: [...new Set(
				findings.flatMap(finding => finding.rule_id ? [finding.rule_id] : [])
			)].sort(),
			findings,
			unassessed_count: findings.filter(
				finding => finding.finding_type === 'unassessed'
			).length,
		},
		dynamic_analysis: dynamic,
	};
}

function staticFindingFixtures(): AuditFindingReport[] {
	return [
		findingFixture('static', {
			rule_id: 'CG002',
			title: 'Insecure AES-ECB mode detected',
			severity: 'HIGH',
			file_path: 'app.py',
			line: 10,
			evidence: 'Static evidence: AES ECB',
			remediation: 'Use an authenticated mode.',
			confidence: 0.9,
		}),
		findingFixture('static', {
			rule_id: 'MLKEM001',
			title: 'ML-KEM usage recognized',
			severity: 'INFO',
			file_path: 'app.py',
			line: 20,
			evidence: 'ML-KEM API recognized.',
			finding_type: 'informational',
			confidence: null,
		}),
	];
}

function findingFixture(
	source: string,
	overrides: Partial<AuditFindingReport> = {}
): AuditFindingReport {
	return {
		rule_id: 'CG002',
		title: 'Observed AES ECB usage',
		description: null,
		severity: 'HIGH',
		category: 'crypto_operation',
		file_path: 'app.py',
		line: 10,
		column: null,
		evidence: 'Observed AES ECB event.',
		explanation: null,
		remediation: 'Use an authenticated mode.',
		fips203_requirement_ids: [],
		fips203_references: [],
		assessment_status: 'observed',
		review_status: 'instrumentation_hook',
		confidence: 'high',
		finding_type: 'issue',
		api: null,
		operation: 'encrypt',
		parameter_set: null,
		run_id: source === 'static' ? null : 'run_0123456789abcdef0123456789abcdef',
		observation_status: source === 'static' ? null : 'observed',
		...overrides,
		evidence_source: source,
	};
}

function previewFinding(
	source: string,
	proposed: string,
	findingPath = 'preview.py',
	proposalPath = findingPath
): AuditFindingReport {
	return findingFixture('static', {
		file_path: findingPath,
		line: 1,
		remediation_advice: {
			status: 'supported',
			applicability: 'context_dependent',
			recommendation_confidence: 'high',
			explanation: {
				detected: 'A source-specific finding was detected.',
				risk: 'The current source may be unsafe.',
				cryptographic_context: 'The finding concerns a cryptographic operation.',
				why_correction_helps: 'The proposal changes the identified operation.',
			},
			recommendation: 'Review the proposed source change.',
			template: null,
			limitations: ['Manual review is still required.'],
			proposal: {
				status: 'display_only',
				applied: false,
				correction: 'Review the proposed source change.',
				why_it_addresses_finding: 'It changes the identified source operation.',
				required_imports: [],
				assumptions: ['The application context is reviewed.'],
				library_api_compatibility: 'Explicit source-specific proposal.',
				migration_considerations: ['Review data compatibility.'],
				manual_decisions: ['Validate application-specific behavior.'],
				properties_preserved: ['Finding provenance'],
				source_preview: {
					file_path: proposalPath,
					original_sha256: createHash('sha256').update(source).digest('hex'),
					proposed_source: proposed,
				},
			},
			validation: {
				status: 'passed',
				checks: ['Proposal structure validated.'],
				limitations: ['Static validation does not establish security.'],
				fips203_requirement_ids: [],
				fips203_references: [],
			},
		},
	});
}

function runPythonBridge(root: string): EngineAuditReport {
	const result = spawnSync(
		'python',
		['-m', 'engine.extension_bridge', '--workspace', root],
		{
			cwd: path.resolve(__dirname, '../../'),
			encoding: 'utf8',
			timeout: 60_000,
			windowsHide: true,
		}
	);
	if (result.error) {
		throw result.error;
	}
	assert.strictEqual(result.status, 0, result.stderr);
	return parseAuditOutput(result.stdout);
}

function eventFixture(
	provenance: string
): RuntimeObservationReport {
	return {
		event_id: '123e4567-e89b-42d3-a456-426614174000',
		run_id: 'run_0123456789abcdef0123456789abcdef',
		category: 'crypto_operation',
		operation: 'encrypt',
		algorithm: 'AES',
		mode: 'ECB',
		key_length_bits: 256,
		iv_nonce_length_bytes: null,
		random_output_length_bytes: null,
		authentication: null,
		security_sensitive: null,
		auth_tag_length_bytes: null,
		randomness_source: null,
		source_file: 'app.py',
		source_line: 10,
		key_correlation_id: null,
		nonce_correlation_id: null,
		collection_status: 'observed',
		provenance,
	};
}

function defaultCoverage(): DynamicCoverageReport {
	return {
		requested: false,
		explicit_opt_in: false,
		isolation_available: false,
		selected_target: null,
		targets_attempted: [],
		registered_hooks: [],
		unsupported_apis: [],
		instrumentation_failures: [],
		observed_event_categories: [],
		event_provenance_counts: {},
		execution_status: 'not_requested',
		status_history: ['not_requested'],
		observation_status: 'not_assessed',
		analysis_status: 'analysis_incomplete',
		authentication_status: 'not_assessed',
		unassessed_observations: [],
		detail_code: null,
	};
}

function dynamicFixture(
	overrides: Omit<Partial<DynamicAnalysisReport>, 'coverage'> & {
		coverage?: Partial<DynamicCoverageReport>;
	} = {}
): DynamicAnalysisReport {
	const base = {
		availability: 'unavailable' as const,
		backend_registered: false,
		execution_occurred: false,
		reason: 'No independently verified isolation backend is registered.',
		coverage: defaultCoverage(),
		runtime_observations: [],
		synthetic_observations: [],
		unverified_observations: [],
		runtime_findings: [],
		synthetic_findings: [],
		unverified_findings: [],
		unobserved_areas: [
			'Workspace code was not executed.',
			'No runtime events were collected.',
		],
		unassessed_areas: [
			'Runtime behavior and unexecuted paths remain unassessed.',
			'Unsupported cryptographic APIs remain unassessed.',
		],
	};
	return {
		...base,
		...overrides,
		coverage: { ...base.coverage, ...overrides.coverage },
	};
}

function runtimeFixture(
	staticFindings = staticFindingFixtures()
): EngineAuditReport {
	const event = eventFixture('instrumentation_hook');
	const finding = findingFixture('runtime', {
		evidence: 'Observed AES ECB event in verified runtime instrumentation.',
		run_id: event.run_id,
		observation_status: 'observed',
	});
	return auditFixture(staticFindings, dynamicFixture({
		availability: 'available',
		backend_registered: true,
		execution_occurred: true,
		reason: null,
		coverage: {
			requested: true,
			explicit_opt_in: true,
			isolation_available: true,
			selected_target: 'app.py',
			targets_attempted: ['app.py'],
			observed_event_categories: ['crypto_operation'],
			event_provenance_counts: { instrumentation_hook: 1 },
			execution_status: 'execution_completed',
			status_history: [
				'not_requested',
				'execution_started',
				'execution_completed',
			],
			observation_status: 'runtime_events_observed',
		},
		runtime_observations: [event],
		runtime_findings: [finding],
		unobserved_areas: [],
	}));
}
