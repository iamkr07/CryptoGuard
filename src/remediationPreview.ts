import { createHash, randomUUID } from 'crypto';
import { constants as fsConstants } from 'fs';
import { promises as fs } from 'fs';
import path from 'path';
import * as vscode from 'vscode';
import {
	type AuditFindingReport,
	type RemediationSourcePreview,
	resolveFindingSourcePath,
} from './audit';

const PREVIEW_SCHEME = 'cryptoguard-remediation-preview';
const MAX_SOURCE_BYTES = 2 * 1024 * 1024;

export class RemediationPreviewError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'RemediationPreviewError';
	}
}

export interface PreparedRemediationPreview {
	readonly id: string;
	readonly originalUri: vscode.Uri;
	readonly proposedUri: vscode.Uri;
	readonly sourcePath: string;
	readonly sourceSha256: string;
}

export interface ApprovedRemediationProposal {
	readonly id: string;
	readonly findingIdentity: string;
	readonly relativePath: string;
	readonly workspaceRoot: string;
	readonly sourcePath: string;
	readonly sourceSha256: string;
	readonly line: number;
	readonly expectedText: string;
	readonly replacement: string;
	readonly ruleId: string | null;
	readonly explanation: string;
	readonly recommendation: string;
	readonly remediationContext: readonly string[];
	readonly fips203RequirementIds: readonly string[];
	readonly fips203References: readonly string[];
}

export type KeepPreviewResult =
	| 'approved'
	| 'already_approved'
	| 'stale_source'
	| 'rejected'
	| 'not_found';

export type ApplyRemediationResult =
	| 'applied'
	| 'not_found'
	| 'not_approved'
	| 'rejected'
	| 'consumed'
	| 'stale_source'
	| 'unsaved_changes'
	| 'read_only'
	| 'edit_rejected'
	| 'save_failed'
	| 'concurrent_change'
	| 'rollback_failed';

interface PreviewState {
	id: string;
	findingIdentity: string;
	workspaceRoot: string;
	workspaceRootPath: string;
	relativePath: string;
	sourcePath: string;
	sourceLine: number;
	sourceSha256: string;
	proposedUri: vscode.Uri;
	proposedSource?: string;
	expectedText: string;
	replacement: string;
	ruleId: string | null;
	explanation: string;
	recommendation: string;
	remediationContext: string[];
	fips203RequirementIds: string[];
	fips203References: string[];
	status: 'pending' | 'approved' | 'rejected' | 'applying' | 'consumed' | 'failed';
}

type DiffOpener = (
	original: vscode.Uri,
	proposed: vscode.Uri,
	title: string,
) => Thenable<unknown>;

type DocumentSaver = (document: vscode.TextDocument) => Thenable<boolean>;

async function openNativeDiff(
	original: vscode.Uri,
	proposed: vscode.Uri,
	title: string,
): Promise<unknown> {
	return vscode.commands.executeCommand(
		'vscode.diff',
		original,
		proposed,
		title,
		{ preview: false },
	);
}

export function isWithinWorkspaceRoot(root: string, file: string): boolean {
	const relative = path.relative(root, file);
	return Boolean(relative) &&
		relative !== '..' &&
		!relative.startsWith(`..${path.sep}`) &&
		!path.isAbsolute(relative);
}

function pathsEqual(left: string, right: string): boolean {
	const resolvedLeft = path.resolve(left);
	const resolvedRight = path.resolve(right);
	return process.platform === 'win32'
		? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
		: resolvedLeft === resolvedRight;
}

function safeRuleId(ruleId: string | null): string {
	return ruleId && /^[A-Za-z0-9_-]{1,32}$/.test(ruleId)
		? ruleId
		: 'finding';
}

function containsLikelySecret(source: string): boolean {
	return /-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/.test(source) ||
		/\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|(?:aes|crypto)?[_-]?key|nonce|iv)\b\s*=\s*(?:b|r|u|br|rb)?(['"])[\s\S]*?\1/i.test(source);
}

export function remediationFindingIdentity(finding: AuditFindingReport): string {
	return createHash('sha256')
		.update(JSON.stringify([
			finding.rule_id,
			finding.file_path,
			finding.line,
			finding.column,
			finding.title,
			finding.evidence,
			finding.api,
			finding.operation,
			finding.mode ?? null,
			finding.finding_type,
		]))
		.digest('hex');
}

export type FindingRescanStatus = 'disappeared' | 'changed' | 'remains';

export function classifyFindingRescan(
	previous: AuditFindingReport,
	currentFindings: readonly AuditFindingReport[],
): FindingRescanStatus {
	const normalizeFindingPath = (value: string | null): string => {
		const normalized = path.normalize(value ?? '').replace(/\\/g, '/');
		return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
	};
	const previousPath = normalizeFindingPath(previous.file_path);
	const matching = currentFindings.filter(finding =>
		finding.rule_id === previous.rule_id &&
		normalizeFindingPath(finding.file_path) === previousPath
	);
	if (!matching.length) {
		return 'disappeared';
	}
	return matching.some(finding =>
		remediationFindingIdentity(finding) === remediationFindingIdentity(previous)
	)
		? 'remains'
		: 'changed';
}

function normalizedLines(text: string): string[] {
	return text.replace(/\r\n|\r/g, '\n').split('\n');
}

function replaceLineText(
	text: string,
	lineNumber: number,
	expectedText: string,
	replacement: string,
): string | undefined {
	const lines = text.split('\n');
	const index = lineNumber - 1;
	if (index < 0 || index >= lines.length || lines[index] !== expectedText) {
		return undefined;
	}
	lines[index] = replacement;
	return lines.join('\n');
}

function rawLineRange(text: string, lineNumber: number): { start: number; end: number } | undefined {
	if (!Number.isInteger(lineNumber) || lineNumber < 1) {
		return undefined;
	}
	let line = 1;
	let start = 0;
	while (line < lineNumber) {
		const lf = text.indexOf('\n', start);
		const cr = text.indexOf('\r', start);
		const delimiter = lf < 0 ? cr : cr < 0 ? lf : Math.min(lf, cr);
		if (delimiter < 0) {
			return undefined;
		}
		start = delimiter + 1;
		if (text[delimiter] === '\r' && text[start] === '\n') {
			start += 1;
		}
		line += 1;
	}
	let end = start;
	while (end < text.length && text[end] !== '\n' && text[end] !== '\r') {
		end += 1;
	}
	return { start, end };
}

function replaceRawLine(
	text: string,
	lineNumber: number,
	expectedText: string,
	replacement: string,
): string | undefined {
	const range = rawLineRange(text, lineNumber);
	if (!range || text.slice(range.start, range.end) !== expectedText) {
		return undefined;
	}
	return `${text.slice(0, range.start)}${replacement}${text.slice(range.end)}`;
}

function decodedUtf8(source: Buffer): string {
	try {
		return new TextDecoder('utf-8', { fatal: true }).decode(source);
	} catch {
		throw new RemediationPreviewError(
			'The source file is not valid UTF-8 and cannot be previewed safely.',
		);
	}
}

async function resolveSourcePath(
	workspaceRoot: string,
	filePath: string,
): Promise<{ root: string; file: string }> {
	const rootCandidate = path.resolve(workspaceRoot);
	const fileCandidate = resolveFindingSourcePath(rootCandidate, filePath);
	if (!fileCandidate) {
		throw new RemediationPreviewError(
			'The proposal source path is outside the selected workspace.',
		);
	}

	let root: string;
	let file: string;
	try {
		[root, file] = await Promise.all([
			fs.realpath(rootCandidate),
			fs.realpath(fileCandidate),
		]);
	} catch {
		throw new RemediationPreviewError(
			'The proposal source file or workspace is no longer available.',
		);
	}
	if (!isWithinWorkspaceRoot(root, file)) {
		throw new RemediationPreviewError(
			'The proposal source path resolves outside the selected workspace.',
		);
	}
	return { root, file };
}

async function readVerifiedSource(
	file: string,
	line: number,
	expectedSha256: string,
): Promise<{ text: string; rawText: string; sha256: string }> {
	try {
		const stat = await fs.stat(file);
		if (!stat.isFile() || stat.size > MAX_SOURCE_BYTES) {
			throw new RemediationPreviewError(
				'The source is not a supported regular file or exceeds the preview size limit.',
			);
		}
		const bytes = await fs.readFile(file);
		const sha256 = createHash('sha256').update(bytes).digest('hex');
		if (sha256 !== expectedSha256.toLowerCase()) {
			throw new RemediationPreviewError(
				'The source changed after the proposal was generated. Run a fresh audit before previewing it.',
			);
		}
		const text = decodedUtf8(bytes);
		const lineCount = text.split(/\r\n|\n|\r/).length;
		if (!Number.isInteger(line) || line < 1 || line > lineCount) {
			throw new RemediationPreviewError(
				'The finding location is no longer valid for the source snapshot.',
			);
		}
		return { text, rawText: bytes.toString('utf8'), sha256 };
	} catch (error) {
		if (error instanceof RemediationPreviewError) {
			throw error;
		}
		throw new RemediationPreviewError(
			'The proposal source file could not be read or validated.',
		);
	}
}

export function redactPreviewContext(value: string): string {
	return value
		.replace(
			/\b(password|passwd|secret|token|api[_-]?key|private[_-]?key|(?:aes|crypto)?[_-]?key|nonce|iv)\b(\s*[:=]\s*)(?:b)?(["'])(.*?)\3/gi,
			'$1$2<redacted>',
		)
		.replace(
			/\b(password|passwd|secret|token|api[_-]?key|private[_-]?key|(?:aes|crypto)?[_-]?key|nonce|iv)\b(\s*[:=]\s*)[A-Za-z0-9+/=_-]{12,}/gi,
			'$1$2<redacted>',
		)
		.replace(
			/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g,
			'<redacted private-key block>',
		)
		.replace(/[\r\n\t]+/g, ' ')
		.trim()
		.slice(0, 1000);
}

export function formatPreviewContext(finding: AuditFindingReport): string[] {
	const advice = finding.remediation_advice;
	if (!advice) {
		return [];
	}
	const lines = [
		`Finding: ${redactPreviewContext(advice.explanation.detected)}`,
		`Risk: ${redactPreviewContext(advice.explanation.risk)}`,
		`Cryptographic context: ${redactPreviewContext(advice.explanation.cryptographic_context)}`,
		`Why the proposal helps: ${redactPreviewContext(advice.explanation.why_correction_helps)}`,
		`Recommendation: ${redactPreviewContext(advice.recommendation)}`,
	];
	if (finding.fips203_requirement_ids.length) {
		lines.push(
			`FIPS 203 requirements: ${finding.fips203_requirement_ids.join(', ')}`,
		);
	}
	if (finding.fips203_references.length) {
		lines.push(
			`FIPS 203 references: ${finding.fips203_references.map(redactPreviewContext).join('; ')}`,
		);
	}
	for (const limitation of advice.limitations) {
		lines.push(`Limitation: ${redactPreviewContext(limitation)}`);
	}
	return lines;
}

export class RemediationPreviewManager implements vscode.Disposable {
	private readonly states = new Map<string, PreviewState>();
	private readonly content = new Map<string, string>();
	private readonly contentChanged = new vscode.EventEmitter<vscode.Uri>();
	private readonly provider: vscode.Disposable;
	private activeId: string | undefined;
	private opening = false;
	private disposed = false;
	private generation = 0;
	private readonly invalidatedWorkspaceRoots = new Set<string>();

	constructor(
		private readonly openDiff: DiffOpener = openNativeDiff,
		private readonly saveDocument: DocumentSaver = document => document.save(),
	) {
		this.provider = vscode.workspace.registerTextDocumentContentProvider(
			PREVIEW_SCHEME,
			{
				onDidChange: this.contentChanged.event,
				provideTextDocumentContent: uri => this.content.get(uri.toString()) ?? '',
			},
		);
	}

	async open(
		workspaceRoot: string,
		finding: AuditFindingReport,
	): Promise<PreparedRemediationPreview> {
		if (this.disposed) {
			throw new RemediationPreviewError('The remediation preview service is disposed.');
		}
		const generation = this.generation;
		const workspaceRootPath = path.resolve(workspaceRoot);
		this.ensureCurrent(generation, workspaceRootPath);
		if (this.opening) {
			throw new RemediationPreviewError(
				'Another remediation preview is already opening.',
			);
		}
		const current = this.activeId ? this.states.get(this.activeId) : undefined;
		if (current?.status === 'pending' || current?.status === 'applying') {
			throw new RemediationPreviewError(
				'Keep or reject the current remediation preview before opening another.',
			);
		}

		const advice = finding.remediation_advice;
		const proposal = advice?.proposal;
		if (
			finding.evidence_source !== 'static' ||
			advice?.status !== 'supported' ||
			advice.applicability === 'manual_review' ||
			advice.applicability === 'unsupported' ||
			advice.validation?.status !== 'passed' ||
			proposal?.status !== 'display_only' ||
			proposal.applied !== false
		) {
			throw new RemediationPreviewError(
				'This finding is not eligible for an interactive remediation preview.',
			);
		}
		const sourcePreview = proposal.source_preview;
		const sourceEdit = proposal.source_edit;
		if (!sourcePreview && !sourceEdit) {
			throw new RemediationPreviewError(
				'No explicit source-specific edit is available. Prose guidance and generic templates cannot be converted into patches.',
			);
		}
		if (
			!finding.file_path ||
			finding.line === null ||
			!Number.isInteger(finding.line) ||
			finding.line < 1 ||
			(sourceEdit && (
				sourceEdit.rule_id !== finding.rule_id ||
				sourceEdit.line !== finding.line ||
				!/^[a-fA-F0-9]{64}$/.test(sourceEdit.original_sha256)
			)) ||
			(sourcePreview && (
				!/^[a-fA-F0-9]{64}$/.test(sourcePreview.original_sha256) ||
				Buffer.byteLength(sourcePreview.proposed_source, 'utf8') > MAX_SOURCE_BYTES ||
				sourcePreview.proposed_source.includes('\0')
			))
		) {
			throw new RemediationPreviewError(
				'The source-specific proposal is incomplete or exceeds the preview limits.',
			);
		}
		this.opening = true;
		try {
			const proposalFilePath = sourceEdit?.file_path ?? sourcePreview?.file_path;
			const originalSha256 = sourceEdit?.original_sha256 ?? sourcePreview?.original_sha256;
			if (!proposalFilePath || !originalSha256) {
				throw new RemediationPreviewError(
					'The source-specific proposal is incomplete.',
				);
			}
			const [findingSource, proposalSource] = await Promise.all([
				resolveSourcePath(workspaceRoot, finding.file_path),
				resolveSourcePath(workspaceRoot, proposalFilePath),
			]);
			if (
				process.platform === 'win32'
					? findingSource.file.toLowerCase() !== proposalSource.file.toLowerCase()
					: findingSource.file !== proposalSource.file
			) {
				throw new RemediationPreviewError(
					'The proposal does not belong to the finding source file.',
				);
			}
			const relativePath = path.relative(
				findingSource.root,
				findingSource.file,
			).split(path.sep).join('/');
			if (sourceEdit && sourceEdit.file_path.replace(/\\/g, '/') !== relativePath) {
				throw new RemediationPreviewError(
					'The source edit path is not the canonical workspace-relative finding path.',
				);
			}
			const currentSource = await readVerifiedSource(
				findingSource.file,
				finding.line,
				originalSha256,
			);
			const originalLines = normalizedLines(currentSource.text);
			const proposedLines = sourcePreview
				? normalizedLines(sourcePreview.proposed_source)
				: undefined;
			let expectedText: string;
			let replacement: string;
			let proposedSource: string;
			let id: string;
			if (sourceEdit) {
				if (
					sourceEdit.proposal_id.length < 1 ||
					this.states.has(sourceEdit.proposal_id) ||
					sourceEdit.expected_text.includes('\0') ||
					sourceEdit.replacement.includes('\0') ||
					/[\r\n]/.test(sourceEdit.expected_text) ||
					/[\r\n]/.test(sourceEdit.replacement) ||
					!sourceEdit.replacement
				) {
					throw new RemediationPreviewError(
						'The explicit source edit is malformed, duplicated, or not a single-line replacement.',
					);
				}
				expectedText = sourceEdit.expected_text;
				replacement = sourceEdit.replacement;
				id = sourceEdit.proposal_id;
				if (originalLines[finding.line - 1] !== expectedText) {
					throw new RemediationPreviewError(
						'The exact expected source text does not match the reported finding line.',
					);
				}
				const updatedLines = [...originalLines];
				updatedLines[finding.line - 1] = replacement;
				proposedSource = updatedLines.join('\n');
			} else {
				if (!proposedLines || proposedLines.length !== originalLines.length) {
					throw new RemediationPreviewError(
						'Only a single-line source edit with no line insertions or deletions can be reviewed or applied.',
					);
				}
				const changedLines = originalLines
					.map((line, index) => line === proposedLines[index] ? -1 : index)
					.filter(index => index >= 0);
				if (
					changedLines.length !== 1 ||
					changedLines[0] !== finding.line - 1 ||
					!proposedLines[changedLines[0]]
				) {
					throw new RemediationPreviewError(
						'The explicit before/after proposal is ambiguous or changes more than the finding line.',
					);
				}
				expectedText = originalLines[changedLines[0]];
				replacement = proposedLines[changedLines[0]];
				proposedSource = proposedLines.join('\n');
				id = randomUUID();
			}
			if (
				currentSource.text.includes('\0') ||
				containsLikelySecret(currentSource.text) ||
				containsLikelySecret(proposedSource)
			) {
				throw new RemediationPreviewError(
					'This source may contain a hardcoded secret and cannot be displayed in a remediation preview.',
				);
			}
			if (proposedSource === normalizedLines(currentSource.text).join('\n')) {
				throw new RemediationPreviewError(
					'The proposal does not change the source file.',
				);
			}
			this.ensureCurrent(generation, workspaceRootPath);

			const proposedUri = vscode.Uri.from({
				scheme: PREVIEW_SCHEME,
				authority: 'proposal',
				path: `/${id}/proposal.py`,
			});
			const state: PreviewState = {
				id,
				findingIdentity: remediationFindingIdentity(finding),
				workspaceRoot: findingSource.root,
				workspaceRootPath,
				relativePath,
				sourcePath: findingSource.file,
				sourceLine: finding.line,
				sourceSha256: currentSource.sha256,
				proposedUri,
				proposedSource,
				expectedText,
				replacement,
				ruleId: finding.rule_id,
				explanation: advice.explanation.why_correction_helps,
				recommendation: advice.recommendation,
				remediationContext: formatPreviewContext(finding),
				fips203RequirementIds: [...finding.fips203_requirement_ids],
				fips203References: [...finding.fips203_references],
				status: 'pending',
			};
			this.states.set(id, state);
			this.content.set(proposedUri.toString(), proposedSource);
			this.contentChanged.fire(proposedUri);
			try {
				await this.openDiff(
					vscode.Uri.file(findingSource.file),
					proposedUri,
					`CryptoGuard remediation preview — ${safeRuleId(finding.rule_id)}`,
				);
			} catch {
				this.reject(id);
				throw new RemediationPreviewError(
					'VS Code could not open the remediation diff. The source remains unchanged.',
				);
			}
			this.ensureCurrent(generation, workspaceRootPath);
			this.activeId = id;
			return {
				id,
				originalUri: vscode.Uri.file(findingSource.file),
				proposedUri,
				sourcePath: findingSource.file,
				sourceSha256: currentSource.sha256,
			};
		} finally {
			this.opening = false;
		}
	}

	async keep(id: string): Promise<KeepPreviewResult> {
		const state = this.states.get(id);
		if (!state) {
			return 'not_found';
		}
		if (state.status === 'rejected') {
			return 'rejected';
		}
		if (state.status !== 'pending' && state.status !== 'approved') {
			return 'not_found';
		}
		if (!(await this.sourceIsCurrent(state))) {
			this.reject(id);
			return 'stale_source';
		}
		if (state.status === 'approved') {
			return 'already_approved';
		}
		state.status = 'approved';
		return 'approved';
	}

	reject(id: string): boolean {
		const state = this.states.get(id);
		if (!state) {
			return false;
		}
		if (state.status === 'rejected') {
			return true;
		}
		if (state.status === 'applying' || state.status === 'consumed') {
			return false;
		}
		state.status = 'rejected';
		state.proposedSource = undefined;
		this.content.delete(state.proposedUri.toString());
		this.contentChanged.fire(state.proposedUri);
		if (this.activeId === id) {
			this.activeId = undefined;
		}
		return true;
	}

	getActivePreviewId(): string | undefined {
		return this.activeId;
	}

	getStatus(id: string): PreviewState['status'] | undefined {
		return this.states.get(id)?.status;
	}

	getApprovedProposals(): ApprovedRemediationProposal[] {
		const approved: ApprovedRemediationProposal[] = [];
		for (const state of this.states.values()) {
			if (state.status !== 'approved' || state.proposedSource === undefined) {
				continue;
			}
			approved.push(this.toApprovedProposal(state));
		}
		return approved;
	}

	getApprovedProposal(id: string): ApprovedRemediationProposal | undefined {
		const state = this.states.get(id);
		return state?.status === 'approved'
			? this.toApprovedProposal(state)
			: undefined;
	}

	async apply(id: string): Promise<ApplyRemediationResult> {
		const state = this.states.get(id);
		if (!state) {
			return 'not_found';
		}
		if (state.status === 'rejected') {
			return 'rejected';
		}
		if (state.status !== 'approved') {
			return state.status === 'pending' ? 'not_approved' : 'consumed';
		}
		const generation = this.generation;
		if (!this.isCurrent(generation, state.workspaceRootPath)) {
			return this.invalidateStaleProposal(state);
		}
		state.status = 'applying';
		let applicationEditor: vscode.TextEditor | undefined;
		let applicationDocument: vscode.TextDocument | undefined;
		let originalDocumentTextForRecovery: string | undefined;
		let expectedDocumentTextForRecovery: string | undefined;
		let expectedRawTextForRecovery: string | undefined;
		let attemptedVersionForRecovery: number | undefined;
		let editWasApplied = false;

		try {
			const [root, file] = await Promise.all([
				fs.realpath(state.workspaceRoot),
				fs.realpath(state.sourcePath),
			]);
			if (!isWithinWorkspaceRoot(root, file) || !pathsEqual(file, state.sourcePath)) {
				return this.invalidateStaleProposal(state);
			}
			let source: Awaited<ReturnType<typeof readVerifiedSource>>;
			try {
				source = await readVerifiedSource(
					file,
					state.sourceLine,
					state.sourceSha256,
				);
			} catch {
				return this.invalidateStaleProposal(state);
			}
			if (source.rawText.startsWith('\uFEFF')) {
				return this.failApplication(state, 'edit_rejected');
			}
			const originalDocumentText = normalizedLines(source.text).join('\n');
			const expectedDocumentText = replaceLineText(
				originalDocumentText,
				state.sourceLine,
				state.expectedText,
				state.replacement,
			);
			const expectedRawText = replaceRawLine(
				source.rawText,
				state.sourceLine,
				state.expectedText,
				state.replacement,
			);
			if (!expectedDocumentText || expectedRawText === undefined) {
				return this.invalidateStaleProposal(state);
			}
			originalDocumentTextForRecovery = originalDocumentText;
			expectedDocumentTextForRecovery = expectedDocumentText;
			expectedRawTextForRecovery = expectedRawText;
			const document = await vscode.workspace.openTextDocument(
				vscode.Uri.file(file),
			);
			applicationDocument = document;
			if (document.isDirty) {
				return this.failApplication(state, 'unsaved_changes');
			}
			if (document.getText() !== originalDocumentText) {
				return this.invalidateStaleProposal(state);
			}
			const stat = await fs.stat(file);
			if ((stat.mode & 0o222) === 0) {
				return this.failApplication(state, 'read_only');
			}
			try {
				await fs.access(file, fsConstants.W_OK);
			} catch {
				return this.failApplication(state, 'read_only');
			}

			const editor = await vscode.window.showTextDocument(document, {
				preserveFocus: true,
				preview: false,
			});
			applicationEditor = editor;
			let latest: Awaited<ReturnType<typeof readVerifiedSource>>;
			try {
				latest = await readVerifiedSource(
					file,
					state.sourceLine,
					state.sourceSha256,
				);
			} catch {
				return this.invalidateStaleProposal(state);
			}
			if (
				document.isDirty ||
				document.getText() !== originalDocumentText ||
				latest.sha256 !== state.sourceSha256
			) {
				return this.invalidateStaleProposal(state);
			}
			const lineIndex = state.sourceLine - 1;
			if (
				lineIndex < 0 ||
				lineIndex >= document.lineCount ||
				document.lineAt(lineIndex).text !== state.expectedText
			) {
				return this.invalidateStaleProposal(state);
			}
			const editRange = new vscode.Range(
				new vscode.Position(lineIndex, 0),
				new vscode.Position(lineIndex, state.expectedText.length),
			);
			const version = document.version;
			let concurrentChange = false;
			let applied = false;
			try {
				applied = await editor.edit(builder => {
					if (
						document.version !== version ||
						document.isDirty ||
						document.lineAt(lineIndex).text !== state.expectedText
					) {
						concurrentChange = true;
						return;
					}
					builder.replace(editRange, state.replacement);
				});
			} catch {
				return this.failApplication(state, 'edit_rejected');
			}
			if (concurrentChange || !applied) {
				return this.failApplication(state, 'concurrent_change');
			}
			editWasApplied = true;
			if (document.getText() !== expectedDocumentText) {
				attemptedVersionForRecovery = document.version;
				return this.failApplication(state, 'concurrent_change');
			}

			const attemptedVersion = document.version;
			attemptedVersionForRecovery = attemptedVersion;
			const [currentRoot, currentFile, currentBytes] = await Promise.all([
				fs.realpath(state.workspaceRoot),
				fs.realpath(state.sourcePath),
				fs.readFile(state.sourcePath),
			]);
			if (
				!this.isCurrent(generation, state.workspaceRootPath) ||
				!isWithinWorkspaceRoot(currentRoot, currentFile) ||
				!pathsEqual(currentFile, state.sourcePath) ||
				createHash('sha256').update(currentBytes).digest('hex') !==
					state.sourceSha256
			) {
				const rolledBack = await this.rollbackIfSafe(
					state,
					editor,
					document,
					attemptedVersion,
					expectedDocumentText,
					originalDocumentText,
					expectedRawText,
				);
				return this.failApplication(
					state,
					rolledBack ? 'stale_source' : 'rollback_failed',
				);
			}
			let saved = false;
			try {
				saved = await this.saveDocument(document);
			} catch {
				saved = false;
			}
			if (
				saved &&
				document.version === attemptedVersion &&
				document.getText() === expectedDocumentText
			) {
				const written = await fs.readFile(file);
				const expectedHash = createHash('sha256')
					.update(Buffer.from(expectedRawText, 'utf8'))
					.digest('hex');
				if (createHash('sha256').update(written).digest('hex') === expectedHash) {
					if (!this.isCurrent(generation, state.workspaceRootPath)) {
						const rolledBack = await this.rollbackIfSafe(
							state,
							editor,
							document,
							attemptedVersion,
							expectedDocumentText,
							originalDocumentText,
							expectedRawText,
						);
						return this.failApplication(
							state,
							rolledBack ? 'stale_source' : 'rollback_failed',
						);
					}
					state.status = 'consumed';
					state.proposedSource = undefined;
					this.content.delete(state.proposedUri.toString());
					this.contentChanged.fire(state.proposedUri);
					if (this.activeId === id) {
						this.activeId = undefined;
					}
					return 'applied';
				}
			}

			const rolledBack = await this.rollbackIfSafe(
				state,
				editor,
				document,
				attemptedVersion,
				expectedDocumentText,
				originalDocumentText,
				expectedRawText,
			);
			return this.failApplication(
				state,
				rolledBack ? 'save_failed' : 'rollback_failed',
			);
		} catch {
			if (
				editWasApplied &&
				applicationEditor &&
				applicationDocument &&
				attemptedVersionForRecovery !== undefined &&
				originalDocumentTextForRecovery !== undefined &&
				expectedDocumentTextForRecovery !== undefined &&
				expectedRawTextForRecovery !== undefined
			) {
				const rolledBack = await this.rollbackIfSafe(
					state,
					applicationEditor,
					applicationDocument,
					attemptedVersionForRecovery,
					expectedDocumentTextForRecovery,
					originalDocumentTextForRecovery,
					expectedRawTextForRecovery,
				);
				return this.failApplication(
					state,
					rolledBack ? 'save_failed' : 'rollback_failed',
				);
			}
			return this.failApplication(state, 'edit_rejected');
		}
	}

	reset(): void {
		this.generation += 1;
		this.invalidatedWorkspaceRoots.clear();
		const changedUris = [...this.states.values()].map(state => state.proposedUri);
		this.states.clear();
		this.content.clear();
		this.activeId = undefined;
		for (const uri of changedUris) {
			this.contentChanged.fire(uri);
		}
	}

	invalidateWorkspaceRoot(workspaceRoot: string): void {
		const invalidatedRoot = path.resolve(workspaceRoot);
		this.invalidatedWorkspaceRoots.add(invalidatedRoot);
		for (const state of this.states.values()) {
			if (
				pathsEqual(state.workspaceRoot, invalidatedRoot) ||
				pathsEqual(state.workspaceRootPath, invalidatedRoot)
			) {
				this.reject(state.id);
			}
		}

	}

	dispose(): void {
		if (this.disposed) {
			return;
		}
		this.reset();
		this.disposed = true;
		this.provider.dispose();
		this.contentChanged.dispose();
	}

	private async sourceIsCurrent(state: PreviewState): Promise<boolean> {
		try {
			const [root, source] = await Promise.all([
				fs.realpath(state.workspaceRoot),
				fs.realpath(state.sourcePath),
			]);
			if (!isWithinWorkspaceRoot(root, source)) {
				return false;
			}
			const stat = await fs.stat(source);
			if (!stat.isFile() || stat.size > MAX_SOURCE_BYTES) {
				return false;
			}
			const bytes = await fs.readFile(source);
			if (
				createHash('sha256').update(bytes).digest('hex') !== state.sourceSha256
			) {
				return false;
			}
			const text = decodedUtf8(bytes);
			return state.sourceLine <= text.split(/\r\n|\n|\r/).length;
		} catch {
			return false;
		}
	}

	private toApprovedProposal(state: PreviewState): ApprovedRemediationProposal {
		return {
			id: state.id,
			findingIdentity: state.findingIdentity,
			relativePath: state.relativePath,
			workspaceRoot: state.workspaceRootPath,
			sourcePath: state.sourcePath,
			sourceSha256: state.sourceSha256,
			line: state.sourceLine,
			expectedText: state.expectedText,
			replacement: state.replacement,
			ruleId: state.ruleId,
			explanation: state.explanation,
			recommendation: state.recommendation,
			remediationContext: [...state.remediationContext],
			fips203RequirementIds: [...state.fips203RequirementIds],
			fips203References: [...state.fips203References],
		};
	}

	private invalidateStaleProposal(state: PreviewState): ApplyRemediationResult {
		state.status = 'rejected';
		state.proposedSource = undefined;
		this.clearPreview(state);
		if (this.activeId === state.id) {
			this.activeId = undefined;
		}
		return 'stale_source';
	}

	private failApplication(
		state: PreviewState,
		result: ApplyRemediationResult,
	): ApplyRemediationResult {
		state.status = 'failed';
		state.proposedSource = undefined;
		this.clearPreview(state);
		if (this.activeId === state.id) {
			this.activeId = undefined;
		}
		return result;
	}

	private clearPreview(state: PreviewState): void {
		this.content.delete(state.proposedUri.toString());
		if (!this.disposed) {
			this.contentChanged.fire(state.proposedUri);
		}
	}

	private async rollbackIfSafe(
		state: PreviewState,
		editor: vscode.TextEditor,
		document: vscode.TextDocument,
		attemptedVersion: number,
		expectedDocumentText: string,
		originalDocumentText: string,
		expectedRawText: string,
	): Promise<boolean> {
		if (
			document.version !== attemptedVersion ||
			document.getText() !== expectedDocumentText
		) {
			return false;
		}
		try {
			const [root, file, currentBytes] = await Promise.all([
				fs.realpath(state.workspaceRoot),
				fs.realpath(state.sourcePath),
				fs.readFile(state.sourcePath),
			]);
			if (!isWithinWorkspaceRoot(root, file) || !pathsEqual(file, state.sourcePath)) {
				return false;
			}
			const currentHash = createHash('sha256').update(currentBytes).digest('hex');
			const expectedWrittenHash = createHash('sha256')
				.update(Buffer.from(expectedRawText, 'utf8'))
				.digest('hex');
			if (
				currentHash !== state.sourceSha256 &&
				currentHash !== expectedWrittenHash
			) {
				return false;
			}
			const lineIndex = state.sourceLine - 1;
			const inverseRange = new vscode.Range(
				new vscode.Position(lineIndex, 0),
				new vscode.Position(lineIndex, state.replacement.length),
			);
			let inverseApplied = false;
			inverseApplied = await editor.edit(builder => {
				if (
					document.version !== attemptedVersion ||
					document.getText() !== expectedDocumentText ||
					document.lineAt(lineIndex).text !== state.replacement
				) {
					return;
				}
				builder.replace(inverseRange, state.expectedText);
			});
			if (!inverseApplied || document.getText() !== originalDocumentText) {
				return false;
			}
			if (currentHash === state.sourceSha256) {
				return true;
			}
			const [currentRoot, currentFile, beforeSaveBytes] = await Promise.all([
				fs.realpath(state.workspaceRoot),
				fs.realpath(state.sourcePath),
				fs.readFile(state.sourcePath),
			]);
			if (
				!isWithinWorkspaceRoot(currentRoot, currentFile) ||
				!pathsEqual(currentFile, state.sourcePath) ||
				createHash('sha256').update(beforeSaveBytes).digest('hex') !== expectedWrittenHash
			) {
				return false;
			}
			const restored = await this.saveDocument(document);
			if (!restored || document.getText() !== originalDocumentText) {
				return false;
			}
			const restoredBytes = await fs.readFile(state.sourcePath);
			return createHash('sha256').update(restoredBytes).digest('hex') ===
				state.sourceSha256;
		} catch {
			return false;
		}
	}

	private ensureCurrent(generation: number, workspaceRoot: string): void {
		if (!this.isCurrent(generation, workspaceRoot)) {
			throw new RemediationPreviewError(
				'The workspace changed while this proposal was opening. Run a fresh audit before previewing it.',
			);
		}
	}

	private isCurrent(generation: number, workspaceRoot: string): boolean {
		return !(
			generation !== this.generation ||
			this.disposed ||
			[...this.invalidatedWorkspaceRoots].some(root =>
				pathsEqual(root, workspaceRoot)
			)
		);
	}
}
