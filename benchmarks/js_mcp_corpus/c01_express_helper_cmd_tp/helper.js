function formatTaskCommand(unitName) {
  return 'systemctl status ' + unitName;
}
module.exports = { formatTaskCommand };
