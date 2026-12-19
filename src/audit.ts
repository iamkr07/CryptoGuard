import { ChildProcess, SpawnOptions, spawn } from 'child_process';
import { existsSync } from 'fs';
import { promises as fs } from 'fs';
import path from 'path';

export interface WorkspaceFolderLike {
	name: string;
	uri: {
		scheme: string;
		fsPath: string;
	};
}

export interface EngineAuditReport {
	schema_version: 2;
	project_root: string;
	files_discovered: number;
	files_scanned: number;
	files_skipped: number;
	finding_count: number;
	report: string;
	static_analysis: StaticAnalysisReport;
	dynamic_analysis: DynamicAnalysisReport;
}

export interface AuditFindingReport {
	rule_id: string | null;
	title: string;
	description: string | null;
	severity: string | null;
	category: string | null;
	file_path: string | null;
	line: number | null;
	column: number | null;
	evidence: string | null;
	explanation: string | null;
	remediation: string | null;
	fips203_requirement_ids: string[];
	fips203_references: string[];
	assessment_status: string | null;
	review_status: string | null;
	confidence: string | number | null;
	evidence_source: string;
	finding_type: string;
	api: string | null;
	operation: string | null;
	mode?: string | null;
	library_version?: string | null;
	parameter_set: string | null;
	run_id: string | null;
	observation_status: string | null;
	remediation_advice?: RemediationAdviceReport;
}

export interface RemediationAdviceReport {
	status: 'supported' | 'manual_review' | 'unsupported';
	applicability: 'high' | 'context_dependent' | 'manual_review' | 'unsupported';
	recommendation_confidence: 'high' | 'medium' | 'low' | 'none';
	explanation: {
		detected: string;
		risk: string;
		cryptographic_context: string;
		why_correction_helps: string;
	};
	recommendation: string;
	template: {
		language: string;
		code: string;
		assumptions: string[];
	} | null;
	limitations: string[];
	proposal?: RemediationProposalReport;
	validation?: RemediationValidationReport;
}

export interface RemediationProposalReport {
	status: 'display_only' | 'manual_review' | 'unsupported';
	applied: false;
	correction: string | null;
	why_it_addresses_finding: string;
	required_imports: string[];
	assumptions: string[];
	library_api_compatibility: string;
	migration_considerations: string[];
	manual_decisions: string[];
	properties_preserved: string[];
	source_preview?: RemediationSourcePreview;
	source_edit?: RemediationSourceEdit;
}

export interface RemediationSourcePreview {
	file_path: string;
	original_sha256: string;
	proposed_source: string;
}

export interface RemediationSourceEdit {
	proposal_id: string;
	rule_id: string;
	file_path: string;
	original_sha256: string;
	line: number;
	expected_text: string;
	replacement: string;
}

export interface RemediationValidationReport {
	status: 'passed' | 'not_validated' | 'invalid';
	checks: string[];
	limitations: string[];
	fips203_requirement_ids: string[];
	fips203_references: string[];
}

export interface StaticAnalysisReport {
	total_findings: number;
	findings_by_severity: Record<string, number>;
	rule_ids: string[];
	findings: AuditFindingReport[];
	unassessed_count: number;
}

export interface RuntimeObservationReport {
	event_id: string;
	run_id: string;
	category: string;
	operation: string;
	algorithm: string;
	mode: string | null;
	key_length_bits: number | null;
	iv_nonce_length_bytes: number | null;
	random_output_length_bytes: number | null;
	authentication: boolean | null;
	security_sensitive: boolean | null;
	auth_tag_length_bytes: number | null;
	randomness_source: string | null;
	source_file: string | null;
	source_line: number | null;
	key_correlation_id: string | null;
	nonce_correlation_id: string | null;
	collection_status: string;
	provenance: string;
}

export interface DynamicCoverageReport {
	requested: boolean;
	explicit_opt_in: boolean;
	isolation_available: boolean;
	selected_target: string | null;
	targets_attempted: string[];
	registered_hooks: string[];
	unsupported_apis: string[];
	instrumentation_failures: string[];
	observed_event_categories: string[];
	event_provenance_counts: Record<string, number>;
	execution_status: string;
	status_history: string[];
	observation_status: string;
	analysis_status: string;
	authentication_status: string;
	unassessed_observations: Array<Record<string, string | number | null>>;
	detail_code: string | null;
}

export interface DynamicAnalysisReport {
	availability: 'available' | 'unavailable';
	backend_registered: boolean;
	execution_occurred: boolean;
	reason: string | null;
	coverage: DynamicCoverageReport;
	runtime_observations: RuntimeObservationReport[];
	synthetic_observations: RuntimeObservationReport[];
	unverified_observations: RuntimeObservationReport[];
	runtime_findings: AuditFindingReport[];
	synthetic_findings: AuditFindingReport[];
	unverified_findings: AuditFindingReport[];
	unobserved_areas: string[];
	unassessed_areas: string[];
}

interface InterpreterCandidate {
	command: string;
	prefixArgs: string[];
}

interface ProcessOutput {
	stdout: string;
	stderr: string;
	code: number;
}

export class WorkspaceUnavailableError extends Error {
	constructor(message = 'Open a local workspace folder before starting an audit.') {
		super(message);
		this.name = 'WorkspaceUnavailableError';
	}
}

export class WorkspaceSelectionRequiredError extends Error {
	readonly folders: readonly WorkspaceFolderLike[];

	constructor(folders: readonly WorkspaceFolderLike[]) {
		super('Select a workspace folder to audit.');
		this.name = 'WorkspaceSelectionRequiredError';
		this.folders = folders;
	}
}

export class EngineNotFoundError extends Error {
	constructor() {
		super('CryptoGuard engine files could not be located in the extension.');
		this.name = 'EngineNotFoundError';
	}
}

export class PythonUnavailableError extends Error {
	constructor() {
		super('Python could not be started. Configure cryptoguard.pythonPath or install Python 3.');
		this.name = 'PythonUnavailableError';
	}
}

export class AuditAlreadyRunningError extends Error {
	constructor() {
		super('A CryptoGuard workspace audit is already running.');
		this.name = 'AuditAlreadyRunningError';
	}
}

export class InvalidAuditOutputError extends Error {
	constructor() {
		super('CryptoGuard returned output that could not be interpreted.');
		this.name = 'InvalidAuditOutputError';
	}
}

export class AuditProcessError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'AuditProcessError';
	}
}

export class AuditCancelledError extends Error {
	constructor() {
		super('CryptoGuard workspace audit was stopped.');
		this.name = 'AuditCancelledError';
	}
}

export function resolveWorkspaceFolder<T extends WorkspaceFolderLike>(
	folders: readonly T[] | undefined,
	activeFolder?: T
): T {
	if (!folders?.length) {
		throw new WorkspaceUnavailableError();
	}

	if (activeFolder && folders.includes(activeFolder)) {
		return activeFolder;
	}

	if (folders.length === 1) {
		return folders[0];
	}

	throw new WorkspaceSelectionRequiredError(folders);
}

export function resolveWorkspacePath(folder: WorkspaceFolderLike): string {
	if (folder.uri.scheme !== 'file' || !folder.uri.fsPath.trim()) {
		throw new WorkspaceUnavailableError(
			'CryptoGuard can audit only a local file-system workspace.'
		);
	}
	return path.resolve(folder.uri.fsPath);
}

export function parseAuditOutput(stdout: string): EngineAuditReport {
	let value: unknown;
	try {
		value = JSON.parse(stdout);
	} catch {
		throw new InvalidAuditOutputError();
	}

	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}

	const result = value;
	if (
		result.schema_version !== 2 ||
		typeof result.project_root !== 'string' ||
		!isNonNegativeInteger(result.files_discovered) ||
		!isNonNegativeInteger(result.files_scanned) ||
		!isNonNegativeInteger(result.files_skipped) ||
		!isNonNegativeInteger(result.finding_count) ||
		typeof result.report !== 'string'
	) {
		throw new InvalidAuditOutputError();
	}

	const staticAnalysis = parseStaticAnalysis(result.static_analysis);
	if (
		result.finding_count !== staticAnalysis.total_findings ||
		staticAnalysis.findings.length !== staticAnalysis.total_findings
	) {
		throw new InvalidAuditOutputError();
	}

	return {
		schema_version: 2,
		project_root: result.project_root,
		files_discovered: result.files_discovered,
		files_scanned: result.files_scanned,
		files_skipped: result.files_skipped,
		finding_count: result.finding_count,
		report: result.report,
		static_analysis: staticAnalysis,
		dynamic_analysis: parseDynamicAnalysis(result.dynamic_analysis),
	};
}

function isNonNegativeInteger(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNullableString(value: unknown): value is string | null {
	return value === null || typeof value === 'string';
}

function readNullableString(
	record: Record<string, unknown>,
	key: string
): string | null {
	const value = record[key];
	if (value === undefined || value === null) {
		return null;
	}
	if (typeof value !== 'string') {
		throw new InvalidAuditOutputError();
	}
	return value;
}

function readNullableInteger(
	record: Record<string, unknown>,
	key: string
): number | null {
	const value = record[key];
	if (value === undefined || value === null) {
		return null;
	}
	if (!isNonNegativeInteger(value) || value === 0) {
		throw new InvalidAuditOutputError();
	}
	return value;
}

function readNullableSourceLine(
	record: Record<string, unknown>,
	key: string
): number | null {
	const value = record[key];
	return isNonNegativeInteger(value) && value > 0 ? value : null;
}

function readStringArray(value: unknown): string[] {
	if (!Array.isArray(value) || !value.every(item => typeof item === 'string')) {
		throw new InvalidAuditOutputError();
	}
	return [...value];
}

function parseFinding(value: unknown, expectedSource: string): AuditFindingReport {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const confidence = value.confidence;
	if (
		typeof value.title !== 'string' ||
		typeof value.finding_type !== 'string' ||
		value.evidence_source !== expectedSource ||
		!(
			confidence === undefined ||
			confidence === null ||
			(typeof confidence === 'string') ||
			(typeof confidence === 'number' && Number.isFinite(confidence))
		)
	) {
		throw new InvalidAuditOutputError();
	}

	const stringArrays = [
		'fips203_requirement_ids',
		'fips203_references',
	] as const;
	for (const key of stringArrays) {
		if (!Array.isArray(value[key]) || !(value[key] as unknown[]).every(
			item => typeof item === 'string'
		)) {
			throw new InvalidAuditOutputError();
		}
	}

	const nullableFields = [
		'rule_id',
		'description',
		'severity',
		'category',
		'file_path',
		'evidence',
		'explanation',
		'remediation',
		'assessment_status',
		'review_status',
		'api',
		'mode',
		'library_version',
		'operation',
		'parameter_set',
		'run_id',
		'observation_status',
	] as const;
	for (const key of nullableFields) {
		if (!isNullableString(value[key] ?? null)) {
			throw new InvalidAuditOutputError();
		}
	}

	const finding: AuditFindingReport = {
		rule_id: readNullableString(value, 'rule_id'),
		title: value.title,
		description: readNullableString(value, 'description'),
		severity: readNullableString(value, 'severity'),
		category: readNullableString(value, 'category'),
		file_path: readNullableString(value, 'file_path'),
		line: readNullableSourceLine(value, 'line'),
		column: readNullableInteger(value, 'column'),
		evidence: readNullableString(value, 'evidence'),
		explanation: readNullableString(value, 'explanation'),
		remediation: readNullableString(value, 'remediation'),
		fips203_requirement_ids: [...value.fips203_requirement_ids as string[]],
		fips203_references: [...value.fips203_references as string[]],
		assessment_status: readNullableString(value, 'assessment_status'),
		review_status: readNullableString(value, 'review_status'),
		confidence: confidence === undefined ? null : confidence as string | number | null,
		evidence_source: expectedSource,
		finding_type: value.finding_type,
		api: readNullableString(value, 'api'),
		mode: readNullableString(value, 'mode'),
		library_version: readNullableString(value, 'library_version'),
		operation: readNullableString(value, 'operation'),
		parameter_set: readNullableString(value, 'parameter_set'),
		run_id: readNullableString(value, 'run_id'),
		observation_status: readNullableString(value, 'observation_status'),
	};
	if (value.remediation_advice !== undefined) {
		finding.remediation_advice = parseRemediationAdvice(value.remediation_advice);
	}
	return finding;
}

function parseRemediationAdvice(value: unknown): RemediationAdviceReport {
	if (!isRecord(value) || !isRecord(value.explanation)) {
		throw new InvalidAuditOutputError();
	}
	const explanation = value.explanation;
	const status = value.status;
	const applicability = value.applicability;
	const confidence = value.recommendation_confidence;
	const template = value.template;
	if (
		!['supported', 'manual_review', 'unsupported'].includes(String(status)) ||
		!['high', 'context_dependent', 'manual_review', 'unsupported'].includes(String(applicability)) ||
		!['high', 'medium', 'low', 'none'].includes(String(confidence)) ||
		typeof value.recommendation !== 'string' ||
		!Array.isArray(value.limitations) ||
		!value.limitations.every(item => typeof item === 'string') ||
		!['detected', 'risk', 'cryptographic_context', 'why_correction_helps'].every(
			key => typeof explanation[key] === 'string'
		)
	) {
		throw new InvalidAuditOutputError();
	}
	let parsedTemplate: RemediationAdviceReport['template'] = null;
	if (template !== null) {
		if (!isRecord(template) ||
			typeof template.language !== 'string' ||
			typeof template.code !== 'string' ||
			!Array.isArray(template.assumptions) ||
			!template.assumptions.every(item => typeof item === 'string')) {
			throw new InvalidAuditOutputError();
		}
		parsedTemplate = {
			language: template.language,
			code: template.code,
			assumptions: [...template.assumptions] as string[],
		};
	}
	const advice: RemediationAdviceReport = {
		status: status as RemediationAdviceReport['status'],
		applicability: applicability as RemediationAdviceReport['applicability'],
		recommendation_confidence: confidence as RemediationAdviceReport['recommendation_confidence'],
		explanation: {
			detected: explanation.detected as string,
			risk: explanation.risk as string,
			cryptographic_context: explanation.cryptographic_context as string,
			why_correction_helps: explanation.why_correction_helps as string,
		},
		recommendation: value.recommendation,
		template: parsedTemplate,
		limitations: [...value.limitations] as string[],
	};
	if (value.proposal !== undefined) {
		advice.proposal = parseRemediationProposal(value.proposal);
	}
	if (value.validation !== undefined) {
		advice.validation = parseRemediationValidation(value.validation);
	}
	return advice;
}

function parseRemediationProposal(value: unknown): RemediationProposalReport {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const stringArrays = [
		'required_imports',
		'assumptions',
		'migration_considerations',
		'manual_decisions',
		'properties_preserved',
	] as const;
	if (
		!['display_only', 'manual_review', 'unsupported'].includes(String(value.status)) ||
		value.applied !== false ||
		!(value.correction === null || typeof value.correction === 'string') ||
		typeof value.why_it_addresses_finding !== 'string' ||
		typeof value.library_api_compatibility !== 'string' ||
		!stringArrays.every(key =>
			Array.isArray(value[key]) &&
			(value[key] as unknown[]).every(item => typeof item === 'string')
		)
	) {
		throw new InvalidAuditOutputError();
	}
	const proposal: RemediationProposalReport = {
		status: value.status as RemediationProposalReport['status'],
		applied: false,
		correction: value.correction,
		why_it_addresses_finding: value.why_it_addresses_finding,
		required_imports: [...value.required_imports as string[]],
		assumptions: [...value.assumptions as string[]],
		library_api_compatibility: value.library_api_compatibility,
		migration_considerations: [...value.migration_considerations as string[]],
		manual_decisions: [...value.manual_decisions as string[]],
		properties_preserved: [...value.properties_preserved as string[]],
	};
	if (value.source_preview !== undefined) {
		if (!isRecord(value.source_preview) ||
			typeof value.source_preview.file_path !== 'string' ||
			!value.source_preview.file_path.trim() ||
			typeof value.source_preview.original_sha256 !== 'string' ||
			!/^[a-fA-F0-9]{64}$/.test(value.source_preview.original_sha256) ||
			typeof value.source_preview.proposed_source !== 'string' ||
			value.source_preview.proposed_source.includes('\0') ||
			Buffer.byteLength(value.source_preview.proposed_source, 'utf8') > 2 * 1024 * 1024) {
			throw new InvalidAuditOutputError();
		}
		proposal.source_preview = {
			file_path: value.source_preview.file_path,
			original_sha256: value.source_preview.original_sha256.toLowerCase(),
			proposed_source: value.source_preview.proposed_source,
		};
	}
	if (value.source_edit !== undefined) {
		const edit = value.source_edit;
		if (
			!isRecord(edit) ||
			typeof edit.proposal_id !== 'string' ||
			!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(edit.proposal_id) ||
			typeof edit.rule_id !== 'string' ||
			!/^[A-Za-z0-9_-]{1,32}$/.test(edit.rule_id) ||
			typeof edit.file_path !== 'string' ||
			!edit.file_path.trim() ||
			typeof edit.original_sha256 !== 'string' ||
			!/^[a-fA-F0-9]{64}$/.test(edit.original_sha256) ||
			!Number.isInteger(edit.line) ||
			(edit.line as number) < 1 ||
			typeof edit.expected_text !== 'string' ||
			!edit.expected_text ||
			Buffer.byteLength(edit.expected_text, 'utf8') > 2 * 1024 * 1024 ||
			/[\r\n\0]/.test(edit.expected_text) ||
			typeof edit.replacement !== 'string' ||
			!edit.replacement ||
			Buffer.byteLength(edit.replacement, 'utf8') > 2 * 1024 * 1024 ||
			/[\r\n\0]/.test(edit.replacement) ||
			value.source_preview !== undefined
		) {
			throw new InvalidAuditOutputError();
		}
		proposal.source_edit = {
			proposal_id: edit.proposal_id,
			rule_id: edit.rule_id,
			file_path: edit.file_path,
			original_sha256: edit.original_sha256.toLowerCase(),
			line: edit.line as number,
			expected_text: edit.expected_text,
			replacement: edit.replacement,
		};
	}
	return proposal;
}

function parseRemediationValidation(value: unknown): RemediationValidationReport {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const stringArrays = [
		'checks',
		'limitations',
		'fips203_requirement_ids',
		'fips203_references',
	] as const;
	if (
		!['passed', 'not_validated', 'invalid'].includes(String(value.status)) ||
		!stringArrays.every(key =>
			Array.isArray(value[key]) &&
			(value[key] as unknown[]).every(item => typeof item === 'string')
		)
	) {
		throw new InvalidAuditOutputError();
	}
	return {
		status: value.status as RemediationValidationReport['status'],
		checks: [...value.checks as string[]],
		limitations: [...value.limitations as string[]],
		fips203_requirement_ids: [...value.fips203_requirement_ids as string[]],
		fips203_references: [...value.fips203_references as string[]],
	};
}

function parseFindingArray(value: unknown, source: string): AuditFindingReport[] {
	if (!Array.isArray(value)) {
		throw new InvalidAuditOutputError();
	}
	return value.map(item => parseFinding(item, source));
}

function parseStaticAnalysis(value: unknown): StaticAnalysisReport {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const findings = parseFindingArray(value.findings, 'static');
	const severityCounts = parseCountMap(value.findings_by_severity);
	const ruleIds = readStringArray(value.rule_ids);
	if (
		!isNonNegativeInteger(value.total_findings) ||
		!isNonNegativeInteger(value.unassessed_count) ||
		value.total_findings !== findings.length ||
		value.unassessed_count !== findings.filter(
			finding => finding.finding_type === 'unassessed'
		).length ||
		Object.values(severityCounts).reduce((total, count) => total + count, 0) !==
			findings.length ||
		ruleIds.some(ruleId => !findings.some(finding => finding.rule_id === ruleId))
	) {
		throw new InvalidAuditOutputError();
	}
	return {
		total_findings: value.total_findings,
		findings_by_severity: severityCounts,
		rule_ids: ruleIds,
		findings,
		unassessed_count: value.unassessed_count,
	};
}

function parseCountMap(value: unknown): Record<string, number> {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const result: Record<string, number> = {};
	for (const [key, count] of Object.entries(value)) {
		if (!key || !isNonNegativeInteger(count)) {
			throw new InvalidAuditOutputError();
		}
		result[key] = count;
	}
	return result;
}

const EXECUTION_STATUSES = new Set([
	'not_requested',
	'opt_in_missing',
	'isolation_unavailable',
	'target_rejected',
	'execution_blocked',
	'execution_started',
	'execution_completed',
	'execution_timed_out',
	'execution_failed',
]);
const OBSERVATION_STATUSES = new Set([
	'not_assessed',
	'runtime_events_observed',
	'synthetic_events_observed',
	'unverified_events_observed',
	'mixed_provenance_events_observed',
	'no_runtime_events_observed',
]);
const AUTHENTICATION_STATUSES = new Set([
	'not_assessed',
	'verification_observed',
	'authenticated_configuration_observed',
	'authentication_operation_observed',
	'unresolved',
	'not_observed',
]);
const EXECUTED_STATUSES = new Set([
	'execution_started',
	'execution_completed',
	'execution_timed_out',
	'execution_failed',
]);
const EVENT_PROVENANCE = new Set([
	'instrumentation_hook',
	'runtime_wrapper',
	'test_fixture',
	'synthetic',
]);
const EVENT_CATEGORIES = new Set([
	'crypto_operation',
	'randomness',
	'key_management',
	'authentication',
]);
const EVENT_OPERATIONS = new Set([
	'encrypt',
	'decrypt',
	'keygen',
	'encapsulate',
	'decapsulate',
	'sign',
	'verify',
	'hash',
	'derive',
	'random',
	'authenticate',
	'other',
	'initialize',
]);
const EVENT_ALGORITHMS = new Set([
	'AES',
	'AES-128',
	'AES-192',
	'AES-256',
	'MD5',
	'SHA-1',
	'ChaCha20',
	'ChaCha20-Poly1305',
	'RSA',
	'DES',
	'3DES',
	'RC4',
	'ECDSA',
	'Ed25519',
	'ML-KEM-512',
	'ML-KEM-768',
	'ML-KEM-1024',
	'SHA-256',
	'SHA-384',
	'SHA-512',
	'SHA3-256',
	'SHAKE128',
	'SHAKE256',
	'HMAC',
	'HKDF',
	'PBKDF2',
	'scrypt',
	'Argon2',
	'unknown',
]);
const EVENT_MODES = new Set([
	'ECB',
	'CBC',
	'CFB',
	'OFB',
	'CTR',
	'GCM',
	'CCM',
	'XTS',
	'Poly1305',
	'unknown',
]);
const RANDOMNESS_SOURCES = new Set([
	'os.urandom',
	'secrets.token_bytes',
	'secrets.token_hex',
	'random',
	'random.random',
	'random.getrandbits',
	'secrets.randbelow',
	'cryptography.random',
	'unknown',
]);

function parseRuntimeObservation(
	value: unknown,
	expectedProvenance: 'runtime' | 'synthetic' | 'unverified'
): RuntimeObservationReport {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const provenance = value.provenance;
	const allowedProvenance = expectedProvenance === 'runtime'
		? new Set(['instrumentation_hook', 'runtime_wrapper'])
		: expectedProvenance === 'synthetic'
			? new Set(['test_fixture', 'synthetic'])
			: new Set(['instrumentation_hook', 'runtime_wrapper']);
	if (
		typeof value.event_id !== 'string' ||
		!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value.event_id) ||
		typeof value.run_id !== 'string' ||
		!/^run_[0-9a-f]{32}$/.test(value.run_id) ||
		typeof value.category !== 'string' ||
		!EVENT_CATEGORIES.has(value.category) ||
		typeof value.operation !== 'string' ||
		!EVENT_OPERATIONS.has(value.operation) ||
		typeof value.algorithm !== 'string' ||
		!EVENT_ALGORITHMS.has(value.algorithm) ||
		!allowedProvenance.has(String(provenance)) ||
		!EVENT_PROVENANCE.has(String(provenance)) ||
		!['observed', 'partial'].includes(String(value.collection_status)) ||
		(value.mode !== null && value.mode !== undefined &&
			(typeof value.mode !== 'string' || !EVENT_MODES.has(value.mode))) ||
		(value.randomness_source !== null && value.randomness_source !== undefined &&
			(typeof value.randomness_source !== 'string' ||
				!RANDOMNESS_SOURCES.has(value.randomness_source)))
	) {
		throw new InvalidAuditOutputError();
	}

	for (const key of [
		'authentication',
		'security_sensitive',
	]) {
		if (value[key] !== undefined && value[key] !== null &&
			typeof value[key] !== 'boolean') {
			throw new InvalidAuditOutputError();
		}
	}
	for (const key of [
		'key_length_bits',
		'iv_nonce_length_bytes',
		'random_output_length_bytes',
		'auth_tag_length_bytes',
		'source_line',
	]) {
		if (value[key] !== undefined && value[key] !== null &&
			(!isNonNegativeInteger(value[key]) || value[key] === 0)) {
			throw new InvalidAuditOutputError();
		}
	}

	const sourceFile = readNullableString(value, 'source_file');
	if (sourceFile !== null &&
		(sourceFile.length > 255 ||
			!/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(sourceFile) ||
			sourceFile.split('/').some(part =>
				part === '.' ||
				part === '..' ||
				/[A-Za-z0-9_-]{32,}/.test(part) ||
				/(?:password|secret|token|credential)[=_-]/i.test(part)
			))) {
		throw new InvalidAuditOutputError();
	}
	const keyId = readNullableString(value, 'key_correlation_id');
	const nonceId = readNullableString(value, 'nonce_correlation_id');
	if (
		(keyId !== null && !/^key_[A-Za-z0-9_-]{20,}$/.test(keyId)) ||
		(nonceId !== null && !/^nonce_[A-Za-z0-9_-]{20,}$/.test(nonceId))
	) {
		throw new InvalidAuditOutputError();
	}

	return {
		event_id: value.event_id as string,
		run_id: value.run_id as string,
		category: value.category as string,
		operation: value.operation as string,
		algorithm: value.algorithm as string,
		mode: readNullableString(value, 'mode'),
		key_length_bits: readNullableInteger(value, 'key_length_bits'),
		iv_nonce_length_bytes: readNullableInteger(value, 'iv_nonce_length_bytes'),
		random_output_length_bytes: readNullableInteger(value, 'random_output_length_bytes'),
		authentication: value.authentication === undefined ? null : value.authentication as boolean | null,
		security_sensitive: value.security_sensitive === undefined ? null : value.security_sensitive as boolean | null,
		auth_tag_length_bytes: readNullableInteger(value, 'auth_tag_length_bytes'),
		randomness_source: readNullableString(value, 'randomness_source'),
		source_file: sourceFile,
		source_line: readNullableInteger(value, 'source_line'),
		key_correlation_id: keyId,
		nonce_correlation_id: nonceId,
		collection_status: value.collection_status as string,
		provenance: provenance as string,
	};
}

function parseObservationArray(
	value: unknown,
	provenance: 'runtime' | 'synthetic' | 'unverified'
): RuntimeObservationReport[] {
	if (!Array.isArray(value)) {
		throw new InvalidAuditOutputError();
	}
	return value.map(item => parseRuntimeObservation(item, provenance));
}

function parseDynamicCoverage(value: unknown): DynamicCoverageReport {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const statusHistory = readStringArray(value.status_history);
	const eventCounts = parseCountMap(value.event_provenance_counts);
	if (
		typeof value.requested !== 'boolean' ||
		typeof value.explicit_opt_in !== 'boolean' ||
		typeof value.isolation_available !== 'boolean' ||
		!isNullableString(value.selected_target ?? null) ||
		!EXECUTION_STATUSES.has(String(value.execution_status)) ||
		!OBSERVATION_STATUSES.has(String(value.observation_status)) ||
		!['analysis_incomplete', 'analysis_complete'].includes(String(value.analysis_status)) ||
		typeof value.authentication_status !== 'string' ||
		!AUTHENTICATION_STATUSES.has(value.authentication_status) ||
		statusHistory.some(status => !EXECUTION_STATUSES.has(status))
	) {
		throw new InvalidAuditOutputError();
	}
	const unassessedObservations = parseUnassessedObservations(
		value.unassessed_observations
	);
	return {
		requested: value.requested,
		explicit_opt_in: value.explicit_opt_in,
		isolation_available: value.isolation_available,
		selected_target: readNullableString(value, 'selected_target'),
		targets_attempted: readStringArray(value.targets_attempted),
		registered_hooks: readStringArray(value.registered_hooks),
		unsupported_apis: readStringArray(value.unsupported_apis),
		instrumentation_failures: readStringArray(value.instrumentation_failures),
		observed_event_categories: readStringArray(value.observed_event_categories),
		event_provenance_counts: eventCounts,
		execution_status: value.execution_status as string,
		status_history: statusHistory,
		observation_status: value.observation_status as string,
		analysis_status: value.analysis_status as string,
		authentication_status: value.authentication_status as string,
		unassessed_observations: unassessedObservations,
		detail_code: readNullableString(value, 'detail_code'),
	};
}

function parseUnassessedObservations(
	value: unknown
): Array<Record<string, string | number | null>> {
	if (!Array.isArray(value)) {
		throw new InvalidAuditOutputError();
	}
	return value.map(item => {
		if (!isRecord(item) ||
			typeof item.kind !== 'string' ||
			typeof item.status !== 'string' ||
			typeof item.run_id !== 'string' ||
			typeof item.event_id !== 'string' ||
			typeof item.evidence_source !== 'string' ||
			typeof item.explanation !== 'string') {
			throw new InvalidAuditOutputError();
		}
		return {
			kind: item.kind,
			status: item.status,
			run_id: item.run_id,
			event_id: item.event_id,
			source_file: readNullableString(item, 'source_file'),
			source_line: readNullableInteger(item, 'source_line'),
			evidence_source: item.evidence_source,
			explanation: item.explanation,
		};
	});
}

function parseDynamicAnalysis(value: unknown): DynamicAnalysisReport {
	if (!isRecord(value)) {
		throw new InvalidAuditOutputError();
	}
	const availability = value.availability;
	const backendRegistered = value.backend_registered;
	const executionOccurred = value.execution_occurred;
	const reason = readNullableString(value, 'reason');
	const coverage = parseDynamicCoverage(value.coverage);
	const runtimeObservations = parseObservationArray(
		value.runtime_observations,
		'runtime'
	);
	const syntheticObservations = parseObservationArray(
		value.synthetic_observations,
		'synthetic'
	);
	const unverifiedObservations = parseObservationArray(
		value.unverified_observations,
		'unverified'
	);
	const runtimeFindings = parseFindingArray(value.runtime_findings, 'runtime');
	const syntheticFindings = parseFindingArray(value.synthetic_findings, 'synthetic');
	const unverifiedFindings = parseFindingArray(
		value.unverified_findings,
		'unverified'
	);
	const provenanceCounts: Record<string, number> = {};
	for (const event of [
		...runtimeObservations,
		...syntheticObservations,
		...unverifiedObservations,
	]) {
		provenanceCounts[event.provenance] =
			(provenanceCounts[event.provenance] ?? 0) + 1;
	}
	const eventCountsMatch = Object.keys(provenanceCounts).length ===
		Object.keys(coverage.event_provenance_counts).length &&
		Object.entries(provenanceCounts).every(([source, count]) =>
			coverage.event_provenance_counts[source] === count
		);
	const runtimeRunIds = new Set(runtimeObservations.map(event => event.run_id));
	const syntheticRunIds = new Set(
		syntheticObservations.map(event => event.run_id)
	);
	const unverifiedRunIds = new Set(
		unverifiedObservations.map(event => event.run_id)
	);

	if (
		(availability !== 'available' && availability !== 'unavailable') ||
		typeof backendRegistered !== 'boolean' ||
		typeof executionOccurred !== 'boolean' ||
		backendRegistered !== (availability === 'available') ||
		(availability === 'unavailable' && !reason) ||
		coverage.isolation_available && !backendRegistered ||
		executionOccurred !== (
			EXECUTED_STATUSES.has(coverage.execution_status) &&
			coverage.targets_attempted.length > 0
		) ||
		(executionOccurred && (!backendRegistered || !coverage.isolation_available)) ||
		((runtimeObservations.length > 0 || runtimeFindings.length > 0) &&
			(!executionOccurred ||
				!['runtime_events_observed', 'mixed_provenance_events_observed'].includes(
					coverage.observation_status
				))) ||
		(runtimeFindings.length > 0 && runtimeObservations.length === 0) ||
		!eventCountsMatch ||
		runtimeFindings.some(finding =>
			!finding.run_id || !runtimeRunIds.has(finding.run_id)
		) ||
		syntheticFindings.some(finding =>
			!finding.run_id || !syntheticRunIds.has(finding.run_id)
		) ||
		unverifiedFindings.some(finding =>
			!finding.run_id || !unverifiedRunIds.has(finding.run_id)
		)
	) {
		throw new InvalidAuditOutputError();
	}

	return {
		availability,
		backend_registered: backendRegistered,
		execution_occurred: executionOccurred,
		reason,
		coverage,
		runtime_observations: runtimeObservations,
		synthetic_observations: syntheticObservations,
		unverified_observations: unverifiedObservations,
		runtime_findings: runtimeFindings,
		synthetic_findings: syntheticFindings,
		unverified_findings: unverifiedFindings,
		unobserved_areas: readStringArray(value.unobserved_areas),
		unassessed_areas: readStringArray(value.unassessed_areas),
	};
}

export function formatAuditReport(
	result: EngineAuditReport,
	severityFilter?: string
): string {
	const dynamic = result.dynamic_analysis;
	const coverage = dynamic.coverage;
	const findings = result.static_analysis.findings.filter(finding =>
		severityFilter === undefined
			? true
			: (finding.severity ?? 'UNKNOWN').toUpperCase() === severityFilter
	);
	const lines = [
		'CRYPTOGUARD WORKSPACE AUDIT',
		'===========================',
		'',
		'1. AUDIT OVERVIEW',
		`Workspace: ${result.project_root}`,
		`Python files: ${result.files_scanned} scanned / ${result.files_discovered} discovered / ${result.files_skipped} skipped`,
		`Static findings: ${findings.length}${severityFilter === undefined
			? ''
			: ` (filtered from ${result.static_analysis.total_findings})`}`,
		'',
		'2. STATIC ANALYSIS',
		'Static analysis does not execute workspace code.',
		'Findings by severity:',
	];

	const severities: Record<string, number> = {};
	for (const finding of findings) {
		const severity = (finding.severity ?? 'UNKNOWN').toUpperCase();
		severities[severity] = (severities[severity] ?? 0) + 1;
	}
	if (Object.keys(severities).length) {
		for (const [severity, count] of Object.entries(severities).sort(([left], [right]) =>
			left.localeCompare(right)
		)) {
			lines.push(`  ${severity}: ${count}`);
		}
	} else {
		lines.push('  None');
	}

	lines.push(
		`Rule IDs: ${[...new Set(findings.flatMap(finding =>
			finding.rule_id ? [finding.rule_id] : []
		))].sort().join(', ') || 'None'}`,
		'Static findings:'
	);
	if (!findings.length) {
		lines.push(severityFilter === undefined
			? '  No static findings were reported.'
			: `  No static findings matched severity ${severityFilter}.`);
	} else {
		for (const finding of findings) {
			lines.push(...formatFinding(finding, 'static'));
		}
	}
	lines.push(
		`Unassessed static findings: ${findings.filter(
			finding => finding.finding_type === 'unassessed'
		).length}`,
		'',
		'3. DYNAMIC ANALYSIS AVAILABILITY',
		`Verified backend registered: ${dynamic.backend_registered ? 'yes' : 'no'}`,
		`Dynamic analysis availability: ${dynamic.availability}`,
		`Project execution actually occurred: ${dynamic.execution_occurred ? 'yes' : 'no'}`,
		`Execution status: ${coverage.execution_status}`,
		`Observation status: ${coverage.observation_status}`,
		`Analysis status: ${coverage.analysis_status}`
	);
	if (dynamic.reason) {
		lines.push(`Reason: ${singleLine(dynamic.reason)}`);
	}
	if (!dynamic.backend_registered) {
		lines.push(
			'Dynamic execution is unavailable without a verified isolation backend.'
		);
	}
	lines.push(
		'',
		'4. RUNTIME OBSERVATIONS',
		`Verified runtime observations: ${dynamic.runtime_observations.length}`
	);
	if (dynamic.runtime_observations.length) {
		for (const event of dynamic.runtime_observations) {
			lines.push(`  ${formatObservation(event)}`);
		}
	} else {
		lines.push('  None reported; this is not evidence of safety.');
	}
	if (dynamic.runtime_findings.length) {
		lines.push('Runtime findings:');
		for (const finding of dynamic.runtime_findings) {
			lines.push(...formatFinding(finding, 'runtime'));
		}
	} else {
		lines.push('Runtime findings: none reported.');
	}
	if (dynamic.synthetic_observations.length || dynamic.synthetic_findings.length) {
		lines.push('Synthetic/test observations (not project runtime evidence):');
		for (const event of dynamic.synthetic_observations) {
			lines.push(`  [synthetic/test] ${formatObservation(event)}`);
		}
		for (const finding of dynamic.synthetic_findings) {
			lines.push(...formatFinding(finding, 'synthetic/test'));
		}
	}
	if (dynamic.unverified_observations.length || dynamic.unverified_findings.length) {
		lines.push('Unverified observations (not verified isolated execution):');
		for (const event of dynamic.unverified_observations) {
			lines.push(`  [unverified] ${formatObservation(event)}`);
		}
		for (const finding of dynamic.unverified_findings) {
			lines.push(...formatFinding(finding, 'unverified'));
		}
	}
	lines.push(
		'',
		'5. COVERAGE AND UNASSESSED AREAS',
		`Targets attempted: ${coverage.targets_attempted.join(', ') || 'None'}`,
		`Observed event categories: ${coverage.observed_event_categories.join(', ') || 'None'}`,
		`Registered hooks: ${coverage.registered_hooks.join(', ') || 'None'}`,
		`Unsupported APIs: ${coverage.unsupported_apis.join(', ') || 'Not reported'}`,
		`Authentication status: ${coverage.authentication_status}`
	);
	for (const area of dynamic.unobserved_areas) {
		lines.push(`Unobserved: ${singleLine(area)}`);
	}
	for (const area of dynamic.unassessed_areas) {
		lines.push(`Unassessed: ${singleLine(area)}`);
	}
	for (const item of coverage.unassessed_observations) {
		lines.push(
			`Unassessed observation: ${singleLine(String(item.kind ?? 'unknown'))} — ${singleLine(String(item.status ?? 'unresolved'))}`
		);
	}
	lines.push(
		'',
		'6. IMPORTANT LIMITATIONS',
		'No runtime observation does not establish safety.',
		'Absence of findings does not prove cryptographic security or FIPS compliance.',
		'Unsupported APIs and unexecuted paths remain unassessed.',
		'Runtime observations do not establish FIPS validation, constant-time behavior, or algorithm correctness.'
	);
	return lines.join('\n');
}

function formatFinding(finding: AuditFindingReport, label: string): string[] {
	const location = finding.file_path
		? `${finding.file_path}:${finding.line ?? '?'}`
		: 'location unavailable';
	const lines = [
		`  [${label}] ${finding.rule_id ?? 'N/A'} ${finding.severity ?? 'UNKNOWN'}: ${singleLine(finding.title)}`,
		`    Location: ${location}`,
		`    Evidence source: ${finding.evidence_source}`,
	];
	if (finding.evidence) {
		lines.push(`    Evidence: ${singleLine(finding.evidence)}`);
	}
	if (finding.api || finding.mode) {
		lines.push(
			`    Cryptographic API: ${finding.api ?? 'not identified'}; mode: ${finding.mode ?? 'not identified'}`
		);
	}
	if (finding.library_version) {
		lines.push(`    Reported library version: ${singleLine(finding.library_version)}`);
	}
	if (finding.description) {
		lines.push(`    Description: ${singleLine(finding.description)}`);
	}
	if (finding.explanation) {
		lines.push(`    Explanation: ${singleLine(finding.explanation)}`);
	}
	if (finding.remediation) {
		lines.push(`    Remediation: ${singleLine(finding.remediation)}`);
	}
	if (finding.fips203_requirement_ids.length) {
		lines.push(`    FIPS 203 requirements: ${finding.fips203_requirement_ids.join(', ')}`);
	}
	if (finding.fips203_references.length) {
		lines.push(`    FIPS 203 references: ${finding.fips203_references.map(singleLine).join('; ')}`);
	}
	if (finding.remediation_advice) {
		const advice = finding.remediation_advice;
		lines.push(
			`    Recommendation status: ${advice.status}; applicability: ${advice.applicability}; recommendation confidence: ${advice.recommendation_confidence}`,
			`    Why potentially insecure: ${singleLine(advice.explanation.risk)}`,
			`    Cryptographic context: ${singleLine(advice.explanation.cryptographic_context)}`,
			`    Why the correction helps: ${singleLine(advice.explanation.why_correction_helps)}`,
			`    Recommended action: ${singleLine(advice.recommendation)}`
		);
		if (advice.template) {
			lines.push(
				`    ${advice.template.language} template (review assumptions before use):`,
				...advice.template.code.split('\n').map(line => `      ${line}`)
			);
			for (const assumption of advice.template.assumptions) {
				lines.push(`      Assumption: ${singleLine(assumption)}`);
			}
		}
		if (advice.proposal) {
			lines.push(
				`    Proposal: ${advice.proposal.status}; applied: no`,
				`    Library/API compatibility: ${singleLine(advice.proposal.library_api_compatibility)}`
			);
			if (advice.proposal.correction) {
				lines.push(
					`    Proposed correction (not applied): ${singleLine(advice.proposal.correction)}`
				);
			}
			if (advice.proposal.required_imports.length) {
				lines.push(
					`    Required imports: ${advice.proposal.required_imports.join(', ')}`
				);
			}
			for (const assumption of advice.proposal.assumptions) {
				lines.push(`    Proposal assumption: ${singleLine(assumption)}`);
			}
			for (const property of advice.proposal.properties_preserved) {
				lines.push(`    Intended property: ${singleLine(property)}`);
			}
			for (const item of advice.proposal.migration_considerations) {
				lines.push(`    Migration consideration: ${singleLine(item)}`);
			}
			for (const item of advice.proposal.manual_decisions) {
				lines.push(`    Manual decision: ${singleLine(item)}`);
			}
		}
		if (advice.validation) {
			lines.push(
				`    Proposal validation: ${advice.validation.status}`,
				`    Validation checks: ${advice.validation.checks.join('; ') || 'None'}`
			);
			for (const limitation of advice.validation.limitations) {
				lines.push(`    Validation limitation: ${singleLine(limitation)}`);
			}
		}
		for (const limitation of advice.limitations) {
			lines.push(`    Remediation limitation: ${singleLine(limitation)}`);
		}
	}
	if (finding.assessment_status) {
		lines.push(`    Assessment: ${singleLine(finding.assessment_status)}`);
	}

	if (finding.confidence !== null) {
		lines.push(`    Confidence: ${finding.confidence}`);
	}
	return lines;
}

export function resolveFindingSourcePath(
	workspaceRoot: string,
	filePath: string
): string | undefined {
	if (!filePath.trim() || path.isAbsolute(filePath)) {
		return undefined;
	}
	const root = path.resolve(workspaceRoot);
	const resolved = path.resolve(root, filePath);
	const relative = path.relative(root, resolved);
	if (
		!relative ||
		relative === '..' ||
		relative.startsWith(`..${path.sep}`) ||
		path.isAbsolute(relative)
	) {
		return undefined;
	}
	return resolved;
}

function formatObservation(event: RuntimeObservationReport): string {
	const mode = event.mode ? `/${event.mode}` : '';
	const location = event.source_file
		? ` at ${event.source_file}:${event.source_line ?? '?'}`
		: '';
	const keyLength = event.key_length_bits === null
		? ''
		: `, key length ${event.key_length_bits} bits`;
	const nonceLength = event.iv_nonce_length_bytes === null
		? ''
		: `, IV/nonce length ${event.iv_nonce_length_bytes} bytes`;
	return `${event.category} ${event.operation} ${event.algorithm}${mode}${keyLength}${nonceLength}${location} (${event.provenance})`;
}

function singleLine(value: string): string {
	return value.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 1000);
}

export interface AuditRunnerOptions {
	pythonPath?: string;
	platform?: NodeJS.Platform;
	spawnProcess?: typeof spawn;
	fileExists?: (filePath: string) => boolean;
	timeoutMs?: number;
	probeTimeoutMs?: number;
	maxOutputBytes?: number;
}

function interpreterCandidates(
	configuredPath: string | undefined,
	platform: NodeJS.Platform
): InterpreterCandidate[] {
	const configured = configuredPath?.trim();
	if (configured) {
		const isWindowsLauncher = ['py', 'py.exe'].includes(
			path.win32.basename(configured).toLowerCase()
		);
		return [{
			command: configured,
			prefixArgs: platform === 'win32' && isWindowsLauncher ? ['-3'] : [],
		}];
	}

	if (platform === 'win32') {
		return [
			{ command: 'py', prefixArgs: ['-3'] },
			{ command: 'python', prefixArgs: [] },
		];
	}
	return [
		{ command: 'python3', prefixArgs: [] },
		{ command: 'python', prefixArgs: [] },
	];
}

function childEnvironment(): NodeJS.ProcessEnv {
	const allowedNames = [
		'PATH',
		'PATHEXT',
		'SYSTEMROOT',
		'WINDIR',
		'TEMP',
		'TMP',
		'USERPROFILE',
		'APPDATA',
		'LOCALAPPDATA',
		'HOME',
	];
	const environment: NodeJS.ProcessEnv = {};
	for (const name of allowedNames) {
		const value = process.env[name];
		if (value !== undefined) {
			environment[name] = value;
		}
	}
	environment.PYTHONUTF8 = '1';
	environment.PYTHONIOENCODING = 'utf-8';
	environment.PYTHONDONTWRITEBYTECODE = '1';
	environment.PYTHONNOUSERSITE = '1';
	return environment;
}

export class WorkspaceAuditRunner {
	private readonly extensionPath: string;
	private pythonPath?: string;
	private readonly platform: NodeJS.Platform;
	private readonly spawnProcess: typeof spawn;
	private readonly fileExists: (filePath: string) => boolean;
	private readonly timeoutMs: number;
	private readonly probeTimeoutMs: number;
	private readonly maxOutputBytes: number;
	private activeChild?: ChildProcess;
	private abortActiveProcess?: (error: Error) => void;
	private busy = false;
	private cancelRequested = false;

	constructor(extensionPath: string, options: AuditRunnerOptions = {}) {
		this.extensionPath = path.resolve(extensionPath);
		this.pythonPath = options.pythonPath;
		this.platform = options.platform ?? process.platform;
		this.spawnProcess = options.spawnProcess ?? spawn;
		this.fileExists = options.fileExists ?? existsSync;
		this.timeoutMs = options.timeoutMs ?? 10 * 60 * 1000;
		this.probeTimeoutMs = options.probeTimeoutMs ?? 8_000;
		this.maxOutputBytes = options.maxOutputBytes ?? 8 * 1024 * 1024;
	}

	setPythonPath(pythonPath: string | undefined): void {
		this.pythonPath = pythonPath;
	}

	async run(
		workspaceRoot: string,
		onProgress?: (message: string) => void
	): Promise<EngineAuditReport> {
		if (this.busy) {
			throw new AuditAlreadyRunningError();
		}
		this.busy = true;
		this.cancelRequested = false;

		try {
			onProgress?.('Validating the selected workspace folder...');
			const root = path.resolve(workspaceRoot);
			const stats = await fs.stat(root).catch(() => undefined);
			this.throwIfCancelled();
			if (!stats?.isDirectory()) {
				throw new WorkspaceUnavailableError(
					'The selected workspace folder is not an accessible directory.'
				);
			}

			this.validateEngineFiles();
			onProgress?.('Discovering the configured Python interpreter...');
			const interpreter = await this.findInterpreter();
			this.throwIfCancelled();
			onProgress?.('Scanning Python files in the selected workspace...');
			const output = await this.runProcess(
				interpreter.command,
				[
					...interpreter.prefixArgs,
					'-m',
					'engine.extension_bridge',
					'--workspace',
					root,
				],
				this.extensionPath,
				this.timeoutMs,
				this.maxOutputBytes,
				onProgress
			);
			this.throwIfCancelled();
			const result = parseAuditOutput(output.stdout);
			const [canonicalRoot, reportedRoot] = await Promise.all([
				fs.realpath(root),
				fs.realpath(result.project_root),
			]);
			if (path.relative(canonicalRoot, reportedRoot) !== '') {
				throw new InvalidAuditOutputError();
			}
			return result;
		} finally {
			this.busy = false;
			this.activeChild = undefined;
			this.abortActiveProcess = undefined;
		}
	}

	terminate(): void {
		this.cancelRequested = true;
		this.abortActiveProcess?.(new AuditCancelledError());
	}

	private throwIfCancelled(): void {
		if (this.cancelRequested) {
			throw new AuditCancelledError();
		}
	}

	private validateEngineFiles(): void {
		const requiredFiles = [
			path.join(this.extensionPath, 'engine', 'extension_bridge.py'),
			path.join(this.extensionPath, 'engine', 'project_scanner.py'),
			path.join(this.extensionPath, 'engine', 'audit_engine.py'),
		];
		if (!requiredFiles.every(filePath => this.fileExists(filePath))) {
			throw new EngineNotFoundError();
		}
	}

	private async findInterpreter(): Promise<InterpreterCandidate> {
		const candidates = interpreterCandidates(this.pythonPath, this.platform);
		for (const candidate of candidates) {
			try {
				await this.runProcess(
					candidate.command,
					[...candidate.prefixArgs, '--version'],
					this.extensionPath,
					this.probeTimeoutMs,
					16 * 1024
				);
				return candidate;
			} catch {
				this.throwIfCancelled();
				if (this.pythonPath?.trim()) {
					throw new PythonUnavailableError();
				}
			}
		}
		throw new PythonUnavailableError();
	}

	private runProcess(
		command: string,
		args: string[],
		cwd: string,
		timeoutMs: number,
		maxOutputBytes: number,
		onProgress?: (message: string) => void
	): Promise<ProcessOutput> {
		return new Promise((resolve, reject) => {
			let child: ChildProcess;
			try {
				const options: SpawnOptions = {
					cwd,
					env: childEnvironment(),
					shell: false,
					windowsHide: true,
				};
				child = this.spawnProcess(command, args, options);
			} catch {
				reject(new AuditProcessError('Could not start the Python process.'));
				return;
			}

			this.activeChild = child;
			let stdout = '';
			let stderr = '';
			let progressBuffer = '';
			let outputBytes = 0;
			let processError: Error | undefined;
			let settled = false;
			let killTimer: NodeJS.Timeout | undefined;
			const timer = setTimeout(() => {
				abort(new AuditProcessError('CryptoGuard audit timed out.'));
			}, timeoutMs);

			const finish = (error?: Error, output?: ProcessOutput): void => {
				if (settled) {
					return;
				}
				settled = true;
				clearTimeout(timer);
				if (killTimer) {
					clearTimeout(killTimer);
				}
				this.activeChild = undefined;
				this.abortActiveProcess = undefined;
				if (error) {
					reject(error);
				} else if (output) {
					resolve(output);
				} else {
					reject(new AuditProcessError('Python process returned no result.'));
				}
			};

			const abort = (error: Error): void => {
				if (processError) {
					return;
				}
				processError = error;
				child.kill('SIGTERM');
				killTimer = setTimeout(() => child.kill('SIGKILL'), 2_000);
			};
			this.abortActiveProcess = abort;

			const collect = (chunk: Buffer | string, destination: 'stdout' | 'stderr'): void => {
				if (processError) {
					return;
				}
				const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
				outputBytes += Buffer.byteLength(text, 'utf8');
				if (outputBytes > maxOutputBytes) {
					abort(new AuditProcessError('CryptoGuard output exceeded the allowed size.'));
					return;
				}
				if (destination === 'stdout') {
					stdout += text;
				} else {
					stderr += text;
					progressBuffer += text;
					let newline = progressBuffer.indexOf('\n');
					while (newline >= 0) {
						const line = progressBuffer.slice(0, newline).trim();
						progressBuffer = progressBuffer.slice(newline + 1);
						const progress = /^CRYPTOGUARD_PROGRESS (\d+) (\d+)$/.exec(line);
						if (progress) {
							onProgress?.(`Scanning Python files: ${progress[1]}/${progress[2]}`);
						} else {
							stderr += `${line}\n`;
						}
						newline = progressBuffer.indexOf('\n');
					}
				}
			};

			child.stdout?.on('data', (chunk: Buffer | string) => collect(chunk, 'stdout'));
			child.stderr?.on('data', (chunk: Buffer | string) => collect(chunk, 'stderr'));
			child.once('error', () => {
				finish(new AuditProcessError('Could not start the Python process.'));
			});
			child.once('close', (code, signal) => {
				if (progressBuffer.trim()) {
					stderr += progressBuffer;
					progressBuffer = '';
				}
				if (processError) {
					finish(processError);
				} else if (code !== 0) {
					const workspaceError = invalidWorkspaceError(stdout);
					if (workspaceError) {
						finish(workspaceError);
						return;
					}
					const detail = stderr.trim().slice(0, 2000);
					finish(new AuditProcessError(
						`Python engine exited with ${code === null ? signal ?? 'no status' : `code ${code}`}.${detail ? ` ${detail}` : ''}`
					));
				} else {
					finish(undefined, { stdout, stderr, code });
				}
			});
		});
	}
}

function invalidWorkspaceError(stdout: string): WorkspaceUnavailableError | undefined {
	try {
		const value: unknown = JSON.parse(stdout);
		if (value && typeof value === 'object') {
			const record = value as Record<string, unknown>;
			if (
				record.schema_version === 2 &&
				record.error === 'invalid_workspace' &&
				typeof record.message === 'string'
			) {
				return new WorkspaceUnavailableError(record.message);
			}
		}
	} catch {
		return undefined;
	}
	return undefined;
}
