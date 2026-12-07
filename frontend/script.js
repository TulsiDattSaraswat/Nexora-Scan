document.addEventListener("DOMContentLoaded", () => {

    // =========================
    // 🔄 PANEL FUNCTIONS
    // =========================
    window.scrollToFeatures = function () {
        document.getElementById('featuresSection').scrollIntoView({
            behavior: 'smooth',
            block: 'start'
        });
    };
    window.openPanel = function (id) {
        if (id === 'featurePanel') {
            const dd = document.getElementById('featuresDropdown');
            dd.classList.toggle('open');

            // close when clicking outside
            const close = (e) => {
                if (!dd.contains(e.target) && !e.target.closest('.nav-links')) {
                    dd.classList.remove('open');
                    document.removeEventListener('click', close);
                }
            };
            setTimeout(() => document.addEventListener('click', close), 0);
            return;
        }
        document.getElementById(id).classList.add("active");
    };

    window.closePanel = function () {
        document.querySelectorAll(".slide-panel").forEach(p => {
            p.classList.remove("active");
        });
    };

    // =========================
    // 🎯 SLIDER (FIXED)
    // =========================
    let currentSlide = 0;

    const slides = document.querySelectorAll(".slide");
    const dots = document.querySelectorAll(".dots span");
    const progressBar = document.querySelector(".top-line");

    let interval;

    function showSlide(index) {
        slides.forEach((slide, i) => {
            slide.classList.remove("active");
            if (dots[i]) dots[i].classList.remove("active");
        });

        slides[index].classList.add("active");
        if (dots[index]) dots[index].classList.add("active");

        // 🔥 Restart progress animation (safe check)
        if (progressBar) {
            progressBar.classList.remove("animate");
            void progressBar.offsetWidth;
            progressBar.classList.add("animate");
        }
    }

    // DOT CLICK
    window.goToSlide = function (index) {
        currentSlide = index;
        showSlide(currentSlide);

        clearInterval(interval);
        startAutoSlide();
    };

    // AUTO SLIDE
    function startAutoSlide() {
        interval = setInterval(() => {
            currentSlide = (currentSlide + 1) % slides.length;
            showSlide(currentSlide);
        }, 3000);
    }

    // INIT
    if (slides.length > 0) {
        showSlide(currentSlide);
        startAutoSlide();
    }

});
