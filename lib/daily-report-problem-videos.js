'use strict';

/**
 * Hidden Wasabi folder for daily-report problem clips.
 * Objects live under the normal job prefix, then:
 *   daily report Problems/{client}/{City}/{Job}/PROBLEM.mp4
 * Keep the folder name and path test aligned with
 * pipeshare-desktop/lib/daily-report-problem-path.mjs.
 */

const DAILY_REPORT_PROBLEMS_FOLDER = 'daily report Problems';

function isDailyReportProblemsRelPath(relPath) {
  const path = String(relPath || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\/+|\/+$/g, '');
  if (!path) return false;
  return path.split('/')[0].toLowerCase() === DAILY_REPORT_PROBLEMS_FOLDER.toLowerCase();
}

function omitDailyReportProblemsTree(tree) {
  if (!tree || typeof tree !== 'object') return tree;
  const folders = (Array.isArray(tree.folders) ? tree.folders : []).filter(
    (row) => !isDailyReportProblemsRelPath(row && row.path)
  );
  const files = (Array.isArray(tree.files) ? tree.files : []).filter(
    (row) => !isDailyReportProblemsRelPath(row && row.path)
  );
  return { ...tree, folders, files };
}

module.exports = {
  DAILY_REPORT_PROBLEMS_FOLDER,
  isDailyReportProblemsRelPath,
  omitDailyReportProblemsTree
};
