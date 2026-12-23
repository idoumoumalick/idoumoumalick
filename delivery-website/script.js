'use strict';

/* ============================================================
 * Livraison Express – script principal
 * Organisation : constantes -> helpers -> modules d'initialisation
 * Toutes les interactions sont câblées via des data-attributs
 * et des classes CSS (aucun style en dur dans le JS).
 * ============================================================ */

// ---------------------------------------------------------------------------
// Constantes & données
// ---------------------------------------------------------------------------

const NAVBAR_SCROLL_THRESHOLD_PX = 50;
const NAVBAR_OFFSET_PX = 80;

/** Données simulées de suivi de colis (à remplacer par un appel API réel). */
const TRACKING_STEPS = [
    { status: 'Colis enregistré',      date: '2024-01-15 08:00', location: 'Paris' },
    { status: 'En transit',            date: '2024-01-15 14:30', location: 'Lyon' },
    { status: 'En cours de livraison', date: '2024-01-16 09:15', location: 'Marseille' },
    { status: 'Livré',                 date: '2024-01-16 11:45', location: 'Marseille' },
];

// ---------------------------------------------------------------------------
// Helpers DOM
// ---------------------------------------------------------------------------

const $  = (selector, scope = document) => scope.querySelector(selector);
const $$ = (selector, scope = document) => [...scope.querySelectorAll(selector)];

/** Crée un élément avec classe(s), texte et enfants optionnels. */
function createElement(tag, { className = '', text = '', children = [] } = {}) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text) el.textContent = text; // textContent => pas d'injection HTML
    children.forEach((child) => el.appendChild(child));
    return el;
}

/** Retourne l'élément ou signale une erreur (évite les échecs silencieux). */
function requireElement(selector) {
    const el = $(selector);
    if (!el) console.warn(`Élément manquant dans le DOM : ${selector}`);
    return el;
}

/** Anti-rebondissement pour les événements fréquents (scroll, resize…). */
function debounce(fn, delayMs = 100) {
    let timerId;
    return (...args) => {
        clearTimeout(timerId);
        timerId = setTimeout(() => fn(...args), delayMs);
    };
}

// ---------------------------------------------------------------------------
// Suivi de colis
// ---------------------------------------------------------------------------

function renderTrackingResult(container, trackingNumber) {
    container.textContent = ''; // purge sûre au lieu d'innerHTML

    const title = createElement('h3', {
        className: 'tracking-title',
        text: `Suivi du colis : ${trackingNumber}`,
    });

    const steps = TRACKING_STEPS.map((step, index) => {
        const isLast = index === TRACKING_STEPS.length - 1;
        const statusNode = createElement('strong', {
            className: 'tracking-step__status',
            text: step.status,
        });
        const detailsNode = createElement('small', {
            className: 'tracking-step__details',
            text: `${step.date} — ${step.location}`,
        });
        return createElement('div', {
            className: `tracking-step${isLast ? ' tracking-step--done' : ''}`,
            children: [statusNode, detailsNode],
        });
    });

    const stepsWrapper = createElement('div', {
        className: 'tracking-steps',
        children: steps,
    });

    const successMessage = createElement('p', {
        className: 'tracking-success',
        text: '✓ Colis livré avec succès !',
    });

    container.append(title, stepsWrapper, successMessage);
}

function handleTrackingSubmit(event) {
    event.preventDefault();

    const input = $('#tracking-number');
    const resultDiv = $('#tracking-result');
    if (!input || !resultDiv) return;

    const trackingNumber = input.value.trim();
    resultDiv.hidden = false;

    if (!trackingNumber) {
        resultDiv.textContent = '';
        resultDiv.appendChild(
            createElement('p', {
                className: 'tracking-error',
                text: 'Veuillez entrer un numéro de suivi valide.',
            })
        );
        return;
    }

    renderTrackingResult(resultDiv, trackingNumber);
}

function initTracking() {
    const form = requireElement('#trackingForm');
    form?.addEventListener('submit', handleTrackingSubmit);
}

// ---------------------------------------------------------------------------
// Formulaire de contact
// ---------------------------------------------------------------------------

function initContactForm() {
    const form = requireElement('#contactForm');
    form?.addEventListener('submit', (event) => {
        event.preventDefault();
        alert("Merci pour votre message ! Nous vous répondrons dans les plus brefs délais.");
        form.reset();
    });
}

// ---------------------------------------------------------------------------
// Navigation & défilement fluide
// ---------------------------------------------------------------------------

function scrollToSection(sectionSelector) {
    const target = $(sectionSelector);
    if (!target) return;
    window.scrollTo({
        top: target.offsetTop - NAVBAR_OFFSET_PX,
        behavior: 'smooth',
    });
}

function initSmoothScrollLinks() {
    $$('a[href^="#"]').forEach((anchor) => {
        anchor.addEventListener('click', (event) => {
            const href = anchor.getAttribute('href');
            if (!href || href === '#') return; // liens "utiles" factices du footer
            event.preventDefault();
            scrollToSection(href);
        });
    });
}

function initNavbarScrollStyle() {
    const navbar = requireElement('.navbar');
    if (!navbar) return;

    const updateNavbar = () => {
        navbar.classList.toggle('navbar--scrolled', window.scrollY > NAVBAR_SCROLL_THRESHOLD_PX);
    };

    updateNavbar();
    window.addEventListener('scroll', debounce(updateNavbar, 50), { passive: true });
}

// ---------------------------------------------------------------------------
// Animations d'apparition (IntersectionObserver)
// ---------------------------------------------------------------------------

function initRevealAnimations() {
    const cards = $$('.service-card, .pricing-card');
    if (!cards.length || !('IntersectionObserver' in window)) return;

    const observer = new IntersectionObserver(
        (entries) => {
            entries.forEach((entry) => {
                if (entry.isIntersecting) {
                    entry.target.classList.add('is-visible');
                    observer.unobserve(entry.target);
                }
            });
        },
        { threshold: 0.1, rootMargin: '0px 0px -50px 0px' }
    );

    cards.forEach((card) => {
        card.classList.add('reveal');
        observer.observe(card);
    });
}

// ---------------------------------------------------------------------------
// Boutons d'action
// ---------------------------------------------------------------------------

/**
 * Délègue les clics sur tous les boutons marqués d'un `data-action`.
 * Actions supportées :
 *   - order       : bouton "Commander" de la navbar
 *   - choose-plan : bouton "Choisir" d'une carte tarif
 *   - scroll-to   : défilement vers la section cible (`data-target`)
 */
function initActionButtons() {
    document.body.addEventListener('click', (event) => {
        const button = event.target.closest('[data-action]');
        if (!button) return;

        switch (button.dataset.action) {
            case 'order':
                alert('Redirection vers la page de commande…');
                break;

            case 'choose-plan': {
                const card = button.closest('.pricing-card');
                const planName = card ? $('h3', card)?.textContent : '';
                alert(`Vous avez choisi le plan ${planName}. Nous allons vous rediriger vers la page de commande.`);
                break;
            }

            case 'scroll-to':
                scrollToSection(button.dataset.target);
                break;
        }
    });
}

// ---------------------------------------------------------------------------
// Point d'entrée
// ---------------------------------------------------------------------------

function initApp() {
    initTracking();
    initContactForm();
    initSmoothScrollLinks();
    initNavbarScrollStyle();
    initRevealAnimations();
    initActionButtons();
    console.log('Site de livraison chargé avec succès ! 🚚');
}

document.addEventListener('DOMContentLoaded', initApp);
