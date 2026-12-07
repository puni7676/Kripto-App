
/**
 * KriptoApp - Main JavaScript
 * Handles webcam, AJAX, file preview, UI interactions,
 * and live WIB clock.
 */

document.addEventListener('DOMContentLoaded', function() {

    // Auto-dismiss alerts after 5 seconds
    const alerts = document.querySelectorAll('.alert-dismissible');

    alerts.forEach(function(alert) {
        setTimeout(function() {
            const bsAlert = bootstrap.Alert.getOrCreateInstance(alert);
            if (bsAlert) {
                bsAlert.close();
            }
        }, 5000);
    });

    // Highlight active nav link
    highlightActiveNav();

    // Add animation delays to cards
    animateCards();

    // Start live WIB clock
    updateWIBClock();
    setInterval(updateWIBClock, 1000);
});


/**
 * LIVE CLOCK - WAKTU INDONESIA BARAT
 * Updates every second using Asia/Jakarta timezone.
 */
function updateWIBClock() {

    const clock = document.getElementById('wib-clock');

    // Stop if clock element does not exist on this page
    if (!clock) return;

    const now = new Date();

    const parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Jakarta',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hourCycle: 'h23'
    }).formatToParts(now);

    const getValue = function(type) {
        const part = parts.find(function(item) {
            return item.type === type;
        });

        return part ? part.value : '';
    };

    const formattedTime =
        getValue('year') + '-' +
        getValue('month') + '-' +
        getValue('day') + ' ' +
        getValue('hour') + ':' +
        getValue('minute') + ':' +
        getValue('second');

    clock.textContent = formattedTime + ' WIB';
}


/**
 * Highlight the active navigation link based on current URL
 */
function highlightActiveNav() {

    const currentPath = window.location.pathname;
    const navLinks = document.querySelectorAll('.navbar-nav .nav-link');

    navLinks.forEach(function(link) {

        const href = link.getAttribute('href');

        if (href && currentPath.startsWith(href) && href !== '/') {
            link.classList.add('active');
            link.style.color = '#00ff41';

        } else if (href === '/' && currentPath === '/') {
            link.classList.add('active');
            link.style.color = '#00ff41';
        }
    });
}


/**
 * Add staggered animation to cards
 */
function animateCards() {

    const cards = document.querySelectorAll('.feature-card');

    cards.forEach(function(card, index) {
        card.style.animationDelay = (index * 0.1) + 's';
    });
}


/**
 * Format file size to human-readable format
 * @param {number} bytes
 * @returns {string}
 */
function formatFileSize(bytes) {

    if (bytes >= 1048576) {
        return (bytes / 1048576).toFixed(1) + ' MB';

    } else if (bytes >= 1024) {
        return (bytes / 1024).toFixed(1) + ' KB';
    }

    return bytes + ' bytes';
}


/**
 * Copy text to clipboard with visual feedback
 */
function copyToClipboard(text, button) {

    navigator.clipboard.writeText(text).then(function() {

        const originalText = button.innerHTML;

        button.innerHTML = '<i class="bi bi-check2 me-1"></i>Disalin!';
        button.classList.add('btn-success');

        setTimeout(function() {
            button.innerHTML = originalText;
            button.classList.remove('btn-success');
        }, 2000);

    }).catch(function(err) {
        console.error('Failed to copy:', err);
    });
}


/**
 * Show a confirmation dialog before destructive actions
 */
function confirmAction(message) {
    return confirm(message || 'Apakah Anda yakin?');
}


/**
 * Display a loading spinner on a button
 */
function setButtonLoading(button, loadingText) {

    button.disabled = true;
    button.dataset.originalText = button.innerHTML;

    button.innerHTML =
        '<span class="spinner-border spinner-border-sm me-1"></span> ' +
        (loadingText || 'Loading...');
}


/**
 * Restore button from loading state
 */
function resetButton(button) {

    button.disabled = false;

    if (button.dataset.originalText) {
        button.innerHTML = button.dataset.originalText;
    }
}


/**
 * Show a toast notification
 */
function showNotification(message, type) {

    type = type || 'info';

    const container = document.querySelector('.container-fluid');

    if (!container) return;

    const alert = document.createElement('div');

    alert.className =
        'alert alert-' + type +
        ' alert-dismissible fade show cyber-alert mt-2';

    alert.setAttribute('role', 'alert');

    let icon = 'info-circle-fill';

    if (type === 'success') {
        icon = 'check-circle-fill';

    } else if (type === 'danger') {
        icon = 'exclamation-triangle-fill';

    } else if (type === 'warning') {
        icon = 'exclamation-circle-fill';
    }

    alert.innerHTML =
        '<i class="bi bi-' + icon + ' me-2"></i>' +
        message +
        '<button type="button" class="btn-close" data-bs-dismiss="alert"></button>';

    container.insertBefore(alert, container.firstChild);

    setTimeout(function() {

        const bsAlert = bootstrap.Alert.getOrCreateInstance(alert);

        if (bsAlert) {
            bsAlert.close();
        }

    }, 5000);
}
